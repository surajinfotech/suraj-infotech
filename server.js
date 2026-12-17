const express = require("express");
const cors = require("cors");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const db = require("./db");
const { createRepo } = require("./repo");
const { hashPasswordAsync, verifyPasswordAsync } = require("./auth-crypto");

const app = express();
app.disable("x-powered-by");

const asyncHandler = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

const PORT = process.env.PORT || 3000;
const TRUST_PROXY = process.env.TRUST_PROXY === "1";
if (TRUST_PROXY) app.set("trust proxy", 1);

// Load .env automatically if present (no external dotenv dependency needed)
(() => {
  try {
    const envPath = path.join(__dirname, ".env");
    if (fs.existsSync(envPath)) {
      const lines = fs.readFileSync(envPath, "utf8").split(/\r?\n/);
      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith("#")) continue;
        const eq = trimmed.indexOf("=");
        if (eq > 0) {
          const k = trimmed.slice(0, eq).trim();
          const v = trimmed.slice(eq + 1).trim().replace(/^["']|["']$/g, "");
          if (!(k in process.env)) process.env[k] = v;
        }
      }
    }
  } catch (_) {}
})();

// ==========================================================
// Security, Password Hashing, CAPTCHA & Secret Admin Route
// ==========================================================
const IS_PROD = process.env.NODE_ENV === "production";
const RAW_ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;
const ENV_ADMIN_HASH = (process.env.ADMIN_PASSWORD_HASH || "").trim();
function isStrongAdminPassword(pw) {
  if (!pw || typeof pw !== "string" || pw.length < 8) return false;
  const weakList = new Set(["password", "admin123", "12345678", "ChangeMeToStrongPassword", "Suraj@7868"]);
  if (weakList.has(pw)) return false;
  return /[a-z]/.test(pw) && /[A-Z]/.test(pw) && /[0-9!@#$%^&*()_+=\-]/.test(pw);
}
if (IS_PROD) {
  if (!ENV_ADMIN_HASH || !ENV_ADMIN_HASH.includes(":")) {
    console.error("SECURITY ERROR: In production, ADMIN_PASSWORD_HASH (not plaintext ADMIN_PASSWORD) is required. Run: node scripts/hash-admin-password.js");
    process.exit(1);
  }
  if (!process.env.ENCRYPTION_SECRET || process.env.ENCRYPTION_SECRET.length < 32) {
    console.error("SECURITY ERROR: In production, separate ENCRYPTION_SECRET (min 32 chars) is required.");
    process.exit(1);
  }
  if (!process.env.ADMIN_TOTP_SECRET) {
    console.error("SECURITY ERROR: In production, ADMIN_TOTP_SECRET is required for mandatory Admin 2FA.");
    process.exit(1);
  }
  if ((process.env.STAFF_PASSWORD || "").trim() && !(process.env.STAFF_PASSWORD_HASH || "").trim()) {
    console.error("SECURITY ERROR: In production, STAFF_PASSWORD_HASH (not plaintext STAFF_PASSWORD) is required.");
    process.exit(1);
  }
  if (!db.isPgConfigured()) {
    console.error("DATABASE ERROR: In production (NODE_ENV=production), DATABASE_URL is required. JSON fallback is strictly disabled.");
    process.exit(1);
  }
} else if (!ENV_ADMIN_HASH && !isStrongAdminPassword(RAW_ADMIN_PASSWORD)) {
  console.error("SECURITY ERROR: Strong ADMIN_PASSWORD or ADMIN_PASSWORD_HASH must be set in .env. Server startup aborted.");
  process.exit(1);
}
const ADMIN_SALT = crypto.randomBytes(16).toString("hex");
let ADMIN_HASH = ENV_ADMIN_HASH ? null : crypto.scryptSync(RAW_ADMIN_PASSWORD, ADMIN_SALT, 32);
let ADMIN_HASH_STORED = ENV_ADMIN_HASH || "";
const SECRET_ADMIN_PATH = "/suraj-portal-9x7k.html";

const MAX_ADMIN_ATTEMPTS = 3;
const MAX_CUSTOMER_LOGIN_ATTEMPTS = 5;
const MAX_INQUIRY_INVALID_ATTEMPTS = 2;
const LOCKOUT_DURATION_MS = 6 * 60 * 60 * 1000; // 6 Hours (Admin & Inquiry)
const CUSTOMER_LOCKOUT_DURATION_MS = 30 * 60 * 1000; // 30 Minutes (Customer)
const SESSION_TTL_MS = 12 * 60 * 60 * 1000; // 12 Hours
const CAPTCHA_TTL_MS = 5 * 60 * 1000; // 5 Minutes

const util = require("util");
const scryptAsync = util.promisify(crypto.scrypt);
const DATA_DIR = path.join(__dirname, "data");
const INQUIRIES_FILE = path.join(DATA_DIR, "inquiries.json");
const CUSTOMERS_FILE = path.join(DATA_DIR, "customers.json");
const CUSTOMERS_SHARDS_DIR = path.join(DATA_DIR, "customers_shards");
const ADMIN_LOCK_FILE = path.join(DATA_DIR, "login-attempts.json");
const CUSTOMER_LOCK_FILE = path.join(DATA_DIR, "customer-attempts.json");
const INQUIRY_LOCK_FILE = path.join(DATA_DIR, "inquiry-attempts.json");
const AUDIT_LOG_FILE = path.join(DATA_DIR, "audit-log.json");
const SESSIONS_FILE = path.join(DATA_DIR, "sessions.json");
const RATE_LIMITS_FILE = path.join(DATA_DIR, "rate-limits.json");
const BACKUPS_DIR = process.env.BACKUP_DIR ? path.resolve(process.env.BACKUP_DIR) : path.join(DATA_DIR, "backups");
const COMPLAINTS_FILE = path.join(DATA_DIR, "complaints.json");
const DOCUMENTS_FILE = path.join(DATA_DIR, "documents.json");
const SHOP_PRODUCTS_FILE = path.join(DATA_DIR, "shop-products.json");
const NOTICES_FILE = path.join(DATA_DIR, "notices.json");
if (!fs.existsSync(NOTICES_FILE)) fs.writeFileSync(NOTICES_FILE, "[]", "utf8");
const PUBLIC_PRODUCT_UPLOADS_DIR = path.join(__dirname, "public", "uploads", "products");
const PUBLIC_NOTICE_UPLOADS_DIR = path.join(__dirname, "public", "uploads", "notices");
if (!fs.existsSync(PUBLIC_NOTICE_UPLOADS_DIR)) fs.mkdirSync(PUBLIC_NOTICE_UPLOADS_DIR, { recursive: true });
if (!fs.existsSync(PUBLIC_PRODUCT_UPLOADS_DIR)) fs.mkdirSync(PUBLIC_PRODUCT_UPLOADS_DIR, { recursive: true });
const PRIVATE_UPLOADS_DIR = path.join(__dirname, "private_uploads");
const QUARANTINE_DIR = path.join(__dirname, "quarantine_uploads");
const DOC_RETENTION_DAYS = Math.max(1, parseInt(process.env.DOC_RETENTION_DAYS || "180", 10));
const RECEIPT_RETENTION_DAYS = Math.max(1, parseInt(process.env.RECEIPT_RETENTION_DAYS || "30", 10));
const DOC_ADMIN_MAX_DOWNLOADS = Math.max(1, parseInt(process.env.DOC_ADMIN_MAX_DOWNLOADS || "5", 10));
const DOC_ADMIN_DEBOUNCE_MS = Math.max(0, parseInt(process.env.DOC_ADMIN_DEBOUNCE_MS || "10000", 10));
const PUBLIC_DIR = path.join(__dirname, "public");

if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
if (!fs.existsSync(CUSTOMERS_SHARDS_DIR)) fs.mkdirSync(CUSTOMERS_SHARDS_DIR, { recursive: true });
if (!fs.existsSync(BACKUPS_DIR)) fs.mkdirSync(BACKUPS_DIR, { recursive: true });
if (!fs.existsSync(PRIVATE_UPLOADS_DIR)) fs.mkdirSync(PRIVATE_UPLOADS_DIR, { recursive: true, mode: 0o700 });
if (!fs.existsSync(QUARANTINE_DIR)) fs.mkdirSync(QUARANTINE_DIR, { recursive: true, mode: 0o700 });

function deriveVaultKey(secretStr) {
  return Buffer.from(
    crypto.hkdfSync("sha256", Buffer.from(secretStr, "utf8"), Buffer.from("suraj-infotech-vault-salt-v1"), Buffer.from("aes-256-gcm-vault-key"), 32)
  );
}

const DEV_VAULT_KEY_FILE = path.join(DATA_DIR, ".dev-vault-key");
const ENV_ENC_SECRET = (process.env.ENCRYPTION_SECRET || "").trim();
if (IS_PROD && (ENV_ENC_SECRET === RAW_ADMIN_PASSWORD || ENV_ENC_SECRET === ENV_ADMIN_HASH)) {
  console.error("SECURITY ERROR: ENCRYPTION_SECRET must never match Admin password or Admin hash.");
  process.exit(1);
}
let EFFECTIVE_ENC_SECRET = ENV_ENC_SECRET;
if (!EFFECTIVE_ENC_SECRET) {
  // Never derive vault encryption key from Admin password; use independent random key in dev
  if (fs.existsSync(DEV_VAULT_KEY_FILE)) {
    EFFECTIVE_ENC_SECRET = fs.readFileSync(DEV_VAULT_KEY_FILE, "utf8").trim();
  } else {
    EFFECTIVE_ENC_SECRET = crypto.randomBytes(32).toString("hex");
    fs.writeFileSync(DEV_VAULT_KEY_FILE, EFFECTIVE_ENC_SECRET, { mode: 0o600 });
  }
}
const ENC_KEY = deriveVaultKey(EFFECTIVE_ENC_SECRET);
const PREV_ENC_SECRET = (process.env.ENCRYPTION_SECRET_PREVIOUS || "").trim();
const PREV_ENC_KEY = PREV_ENC_SECRET ? deriveVaultKey(PREV_ENC_SECRET) : null;
const PREV_ENC_KEY_LEGACY = PREV_ENC_SECRET ? crypto.createHash("sha256").update(PREV_ENC_SECRET).digest() : null;
const repo = createRepo({
  DATA_DIR,
  INQUIRIES_FILE,
  CUSTOMERS_SHARDS_DIR,
  AUDIT_LOG_FILE,
  COMPLAINTS_FILE,
  DOCUMENTS_FILE,
  SHOP_PRODUCTS_FILE,
  PRIVATE_UPLOADS_DIR,
  ADMIN_LOCK_FILE,
  CUSTOMER_LOCK_FILE,
  INQUIRY_LOCK_FILE,
  SESSIONS_FILE,
  RATE_LIMITS_FILE
});

if (!repo.usePg()) {
  for (const [f, def] of [
    [INQUIRIES_FILE, "[]"],
    [CUSTOMERS_FILE, "[]"],
    [ADMIN_LOCK_FILE, "{}"],
    [CUSTOMER_LOCK_FILE, "{}"],
    [INQUIRY_LOCK_FILE, "{}"],
    [AUDIT_LOG_FILE, "[]"],
    [SESSIONS_FILE, "{}"],
    [COMPLAINTS_FILE, "[]"],
    [DOCUMENTS_FILE, "[]"],
    [SHOP_PRODUCTS_FILE, "[]"],
    [RATE_LIMITS_FILE, "{}"]
  ]) {
    if (!fs.existsSync(f)) fs.writeFileSync(f, def, "utf8");
  }
}

const allowedOrigins = (process.env.ALLOWED_ORIGIN || `http://localhost:${PORT},http://127.0.0.1:${PORT}`)
  .split(",")
  .map((o) => o.trim())
  .filter(Boolean);

app.use((req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "SAMEORIGIN");
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  res.setHeader("Permissions-Policy", "geolocation=(), microphone=(), camera=()");
  res.setHeader(
    "Content-Security-Policy",
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'"
  );
  if (TRUST_PROXY) {
    if (req.headers["x-forwarded-proto"] === "http") {
      const allowedHosts = allowedOrigins
        .map((o) => { try { return new URL(o).host.toLowerCase(); } catch (_) { return ""; } })
        .filter(Boolean);
      const rawHost = String(req.headers.host || "").trim().toLowerCase().replace(/[\r\n]/g, "");
      const safeHost = allowedHosts.includes(rawHost) ? rawHost : (allowedHosts[0] || "");
      const rawUrl = String(req.url || "/").replace(/[\r\n]/g, "");
      const safePath = rawUrl.startsWith("/") && !rawUrl.startsWith("//") && !rawUrl.startsWith("/\\") ? rawUrl : "/";
      if (!safeHost) {
        return res.status(400).send("Invalid Host");
      }
      return res.redirect(301, `https://${safeHost}${safePath}`);
    }
    res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  }
  next();
});

// Global API Flood Limiter (Distributed via repo.consumeRateLimit / PostgreSQL, bounded RAM fallback)
const apiRateMap = new Map();
app.use("/api/", async (req, res, next) => {
  const ip = getClientIp(req);
  try {
    const rl = await repo.consumeRateLimit(`api_global:${ip}`, 60 * 1000, 300);
    if (!rl.allowed) {
      return res.status(429).json({
        success: false,
        error: "बहुत अधिक रिक्वेस्ट भेजी गई हैं। कृपया 1 मिनट बाद प्रयास करें।"
      });
    }
    return next();
  } catch (_) {
    const now = Date.now();
    const hits = (apiRateMap.get(ip) || []).filter((t) => now - t < 60000);
    if (hits.length >= 300) {
      return res.status(429).json({
        success: false,
        error: "बहुत अधिक रिक्वेस्ट भेजी गई हैं। कृपया 1 मिनट बाद प्रयास करें।"
      });
    }
    hits.push(now);
    setBoundedMap(apiRateMap, ip, hits);
    return next();
  }
});

app.use(
  cors({
    origin(origin, callback) {
      if (!origin || allowedOrigins.includes(origin)) return callback(null, true);
      return callback(new Error("Not allowed by CORS"));
    }
  })
);

app.use("/api/customer/documents", express.json({ limit: "3mb" }));
app.use("/api/admin/receipts", express.json({ limit: "3mb" }));
app.use("/api/admin/shop-products", express.json({ limit: "3mb" }));
app.use("/api/admin/notices", express.json({ limit: "3mb" }));
app.use("/api/admin/backup/restore", express.json({ limit: "25mb" }));
app.use("/api/inquiries", express.json({ limit: "600kb" }));
app.use(express.json({ limit: "64kb" }));

// Block common scanner admin paths
app.use(["/private_uploads", "/quarantine_uploads", "/data"], (req, res) => {
  res.status(404).send("Not Found");
});
app.use(["/admin", "/admin.html", "/wp-admin", "/wp-login.php", "/phpmyadmin", "/login", "/.env", "/.env.example", "/.git", "/package.json", "/package-lock.json", "/server.js", "/repo.js", "/db.js", "/auth-crypto.js", "/schema.sql"], (req, res) => {
  res.status(404).send("Not Found");
});

app.use((req, res, next) => {
  if (/^\/(images|css|js)\//.test(req.path)) {
    res.setHeader("Cache-Control", "public, max-age=86400");
  }
  next();
});
app.use(express.static(PUBLIC_DIR, { dotfiles: "ignore" }));

function hashToken(token) {
  return crypto.createHash("sha256").update(String(token || "")).digest("hex");
}

const adminSessions = new Map();
const customerSessions = new Map();
const activePhoneTokenMap = new Map();
const captchaStore = new Map();

function loadPersistentSessions() {
  try {
    const saved = readJson(SESSIONS_FILE, {});
    const now = Date.now();
    if (saved && saved.admin && typeof saved.admin === "object") {
      for (const [k, v] of Object.entries(saved.admin)) {
        if (v && v.expiresAt > now) adminSessions.set(k, v);
      }
    }
    if (saved && saved.customer && typeof saved.customer === "object") {
      for (const [k, v] of Object.entries(saved.customer)) {
        if (v && v.expiresAt > now && v.customer) {
          customerSessions.set(k, v);
          activePhoneTokenMap.set(v.customer.phone, k);
        }
      }
    }
  } catch (_) {}
}

let __sessSaveTimer = null;
function flushPersistentSessionsNow() {
  try {
    const now = Date.now();
    const admin = {};
    for (const [k, v] of adminSessions.entries()) {
      if (v && v.expiresAt > now) admin[k] = v;
    }
    const customer = {};
    for (const [k, v] of customerSessions.entries()) {
      if (v && v.expiresAt > now) customer[k] = v;
    }
    writeJsonAtomic(SESSIONS_FILE, { admin, customer });
  } catch (_) {}
}
function savePersistentSessions() {
  if (__sessSaveTimer) return;
  __sessSaveTimer = setTimeout(() => {
    __sessSaveTimer = null;
    flushPersistentSessionsNow();
  }, 1500);
  if (__sessSaveTimer.unref) __sessSaveTimer.unref();
}
async function gracefulShutdown() {
  if (!repo.usePg()) flushPersistentSessionsNow();
  await db.closePool();
  process.exit(0);
}
process.on("SIGTERM", gracefulShutdown);
process.on("SIGINT", gracefulShutdown);
loadPersistentSessions();

function parseCookies(req) {
  const out = {};
  const raw = (req.headers && req.headers.cookie) || "";
  for (const part of raw.split(";")) {
    const eq = part.indexOf("=");
    if (eq > 0) {
      const k = part.slice(0, eq).trim();
      const v = part.slice(eq + 1).trim();
      try { out[k] = decodeURIComponent(v); } catch (_) { out[k] = v; }
    }
  }
  return out;
}

function getUserAgentHash(req) {
  const ua = String((req && req.headers && req.headers["user-agent"]) || "");
  return crypto.createHash("sha256").update(ua).digest("hex");
}

function setSessionCookie(res, name, token, maxAgeSec = 12 * 60 * 60) {
  const secureFlag = (IS_PROD || TRUST_PROXY) ? "; Secure" : "";
  const sameSite = IS_PROD ? "Strict" : "Lax";
  const cookie = `${name}=${encodeURIComponent(token)}; HttpOnly; SameSite=${sameSite}; Path=/; Max-Age=${maxAgeSec}${secureFlag}`;
  const prev = res.getHeader ? res.getHeader("Set-Cookie") : null;
  if (prev) {
    const arr = Array.isArray(prev) ? prev : [prev];
    res.setHeader("Set-Cookie", [...arr, cookie]);
  } else {
    res.setHeader("Set-Cookie", cookie);
  }
}

function clearSessionCookie(res, name) {
  const secureFlag = (IS_PROD || TRUST_PROXY) ? "; Secure" : "";
  const sameSite = IS_PROD ? "Strict" : "Lax";
  const cookie = `${name}=; HttpOnly; SameSite=${sameSite}; Path=/; Max-Age=0${secureFlag}`;
  const prev = res.getHeader ? res.getHeader("Set-Cookie") : null;
  if (prev) {
    const arr = Array.isArray(prev) ? prev : [prev];
    res.setHeader("Set-Cookie", [...arr, cookie]);
  } else {
    res.setHeader("Set-Cookie", cookie);
  }
}

function getClientIp(req) {
  if (TRUST_PROXY) return req.ip || req.socket?.remoteAddress || "unknown";
  return req.socket?.remoteAddress || "unknown";
}

function readJson(filePath, fallback) {
  try {
    return JSON.parse(fs.readFileSync(filePath, "utf8") || JSON.stringify(fallback));
  } catch (err) {
    return fallback;
  }
}

function writeJsonAtomic(filePath, data) {
  const tmpPath = `${filePath}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
  fs.writeFileSync(tmpPath, JSON.stringify(data, null, 2), "utf8");
  fs.renameSync(tmpPath, filePath);
}

function extractGenuineIndianPhone(raw) {
  const s = String(raw || "").trim();
  if (!s) return "";
  if (s.startsWith("+") && !s.startsWith("+91")) return "";
  const digits = s.replace(/\D/g, "");
  let num10 = digits;
  if (digits.length === 12 && digits.startsWith("91")) num10 = digits.slice(2);
  else if (digits.length === 11 && digits.startsWith("0")) num10 = digits.slice(1);
  else if (digits.length !== 10) return "";
  if (!/^[6-9]\d{9}$/.test(num10)) return "";
  if (/^(\d)\1{9}$/.test(num10)) return "";
  return num10;
}

function sanitizeText(val, maxLen) {
  return String(val || "").replace(/[<>]/g, "").trim().slice(0, maxLen);
}

function formatRemainingTime(ms) {
  const totalMinutes = Math.ceil(ms / 60000);
  const hours = Math.floor(totalMinutes / 60);
  const mins = totalMinutes % 60;
  if (hours > 0 && mins > 0) return `${hours} घंटे ${mins} मिनट`;
  if (hours > 0) return `${hours} घंटे`;
  return `${mins} मिनट`;
}

// Password hashing & verification provided by ./auth-crypto (Argon2id + scrypt)

function appendAuditLog(action, actor, ip, details = {}) {
  repo.appendAuditLog({
    id: `aud_${Date.now()}_${crypto.randomBytes(3).toString("hex")}`,
    action: sanitizeText(action, 60),
    actor: sanitizeText(actor, 60),
    ip: sanitizeText(ip, 60),
    details,
    createdAt: new Date().toISOString()
  }).catch(() => {});
}

async function buildFullDataSnapshot(includeVault = false) {
  return repo.buildFullDataSnapshot(includeVault);
}

async function runDailyBackup() {
  try {
    const stamp = new Date().toISOString().slice(0, 10);
    // Remove any legacy unencrypted plaintext daily backups
    for (const f of fs.readdirSync(BACKUPS_DIR)) {
      if (/^backup-.*\.json$/.test(f) && !f.endsWith(".enc.json")) {
        secureDeleteFile(path.join(BACKUPS_DIR, f));
      }
    }
    const dest = path.join(BACKUPS_DIR, `backup-${stamp}.enc.json`);
    const snap = await buildFullDataSnapshot(true);
    const jsonBuf = Buffer.from(JSON.stringify(snap), "utf8");
    const checksum = crypto.createHash("sha256").update(jsonBuf).digest("hex");
    const { encrypted, ivHex, tagHex } = encryptBuffer(jsonBuf);
    const envelope = {
      format: "SURAJ_ENC_BACKUP_V1",
      createdAt: new Date().toISOString(),
      checksumSha256: checksum,
      ivHex,
      tagHex,
      vaultFileCount: Object.keys(snap.vaultFiles || {}).length,
      payloadBase64: encrypted.toString("base64")
    };
    writeJsonAtomic(dest, envelope);
    try { fs.chmodSync(dest, 0o600); } catch (_) {}
    const files = fs.readdirSync(BACKUPS_DIR).filter((f) => /^backup-.*\.enc\.json$/.test(f)).sort();
    while (files.length > 7) {
      const old = files.shift();
      secureDeleteFile(path.join(BACKUPS_DIR, old));
    }
    return dest;
  } catch (_) {
    return null;
  }
}

// 1-Million-Scale Sharded Customer Store (1,000 O(1) shards + 150-shard LRU RAM cache)
const SHARD_CACHE_MAX = 150;
const shardCache = new Map();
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
    const oldest = shardCache.keys().next().value;
    shardCache.delete(oldest);
  }
  shardCache.set(key, obj);
  return obj;
}
function findCustomerByPhone(phone) {
  const key = getShardKey(phone);
  const shard = loadShard(key);
  return shard[phone] || null;
}
function saveCustomerToShard(customer) {
  const key = getShardKey(customer.phone);
  const shard = loadShard(key);
  shard[customer.phone] = customer;
  writeJsonAtomic(getShardPath(key), shard);
}
function signCustomerTokenPayload(payload) {
  const b64 = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  const sig = crypto.createHmac("sha256", ENC_KEY).update(b64).digest("base64url");
  return `S1.${b64}.${sig}`;
}

async function issueAdminSession(role, req) {
  const oldTok = (req && ((req.headers.authorization || "").replace(/^Bearer\s+/i, "").trim() || parseCookies(req).suraj_adm_sid)) || "";
  if (oldTok) {
    const oldHash = hashToken(oldTok);
    adminSessions.delete(oldHash);
    await repo.deleteSession(oldHash);
  }
  const token = crypto.randomBytes(32).toString("base64url");
  const tokenHash = hashToken(token);
  const uaHash = getUserAgentHash(req);
  const expiresAtMs = Date.now() + SESSION_TTL_MS;
  setBoundedMap(adminSessions, tokenHash, { role, userAgentHash: uaHash, createdAt: Date.now(), expiresAt: expiresAtMs });
  await repo.createSession({
    tokenHash,
    subjectType: "admin",
    subjectId: role,
    role,
    userAgentHash: uaHash,
    expiresAtMs
  });
  return token;
}

async function verifyCustomerToken(token, req = null) {
  if (!token || typeof token !== "string") return null;
  const tokenHash = hashToken(token);
  if (token.startsWith("S1.")) {
    const parts = token.split(".");
    if (parts.length !== 3) return null;
    const [, b64, sig] = parts;
    const expectedSig = crypto.createHmac("sha256", ENC_KEY).update(b64).digest("base64url");
    const sigBuf = Buffer.from(sig, "utf8");
    const expBuf = Buffer.from(expectedSig, "utf8");
    if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) return null;
    try {
      const payload = JSON.parse(Buffer.from(b64, "base64url").toString("utf8"));
      if (!payload || !payload.phone || !payload.id || !payload.sid || Date.now() > Number(payload.exp || 0)) return null;
      if (req && payload.ua && payload.ua !== getUserAgentHash(req)) return null;
      const sess = await repo.getSession(tokenHash);
      if (!sess || sess.subjectType !== "customer" || Date.now() > sess.expiresAt) return null;
      if (req && sess.userAgentHash && sess.userAgentHash !== getUserAgentHash(req)) {
        await repo.deleteSession(tokenHash);
        return null;
      }
      const cust = await repo.findCustomerByPhone(payload.phone);
      if (!cust || cust.id !== payload.id || cust.activeSessionId !== payload.sid) return null;
      return { id: cust.id, name: cust.name, phone: cust.phone };
    } catch (err) {
      if (db.isDbUnavailableError(err)) throw err;
      return null;
    }
  }
  return null;
}

async function issueCustomerSession(customerObj, req = null) {
  const oldTok = (req && ((req.headers.authorization || "").replace(/^Bearer\s+/i, "").trim() || parseCookies(req).suraj_cust_sid)) || "";
  if (oldTok) await repo.deleteSession(hashToken(oldTok));
  await repo.deleteSessionsBySubject("customer", customerObj.id);
  const sid = crypto.randomBytes(16).toString("hex");
  const uaHash = getUserAgentHash(req);
  const expiresAtMs = Date.now() + SESSION_TTL_MS;
  customerObj.activeSessionId = sid;
  await repo.updateCustomerSession(customerObj.phone, sid);
  const token = signCustomerTokenPayload({
    id: customerObj.id,
    phone: customerObj.phone,
    name: customerObj.name,
    sid,
    ua: uaHash,
    exp: expiresAtMs
  });
  await repo.createSession({
    tokenHash: hashToken(token),
    subjectType: "customer",
    subjectId: customerObj.id,
    role: "customer",
    phone: customerObj.phone,
    userAgentHash: uaHash,
    expiresAtMs
  });
  return token;
}

let customerLockCache = null;
function getCustomerLockMap() {
  if (!customerLockCache) customerLockCache = readJson(CUSTOMER_LOCK_FILE, {});
  return customerLockCache;
}
function saveCustomerLockMap(map) {
  const keys = Object.keys(map);
  if (keys.length > 50000) {
    for (const k of keys.slice(0, keys.length - 50000)) delete map[k];
  }
  writeJsonAtomic(CUSTOMER_LOCK_FILE, map);
}

function setBoundedMap(map, key, val, max = 50000) {
  if (!map.has(key) && map.size >= max) {
    const oldest = map.keys().next().value;
    map.delete(oldest);
  }
  map.set(key, val);
}

// Auto-migrate any existing customers.json records into O(1) shards on startup
(() => {
  try {
    const legacy = readJson(CUSTOMERS_FILE, []);
    if (Array.isArray(legacy) && legacy.length > 0) {
      for (const c of legacy) {
        if (c && c.phone) saveCustomerToShard(c);
      }
      writeJsonAtomic(CUSTOMERS_FILE, []);
    }
  } catch (_) {}
})();


// ==================== AES-256-GCM & TOTP 2FA & RBAC HELPERS ====================
function encryptBuffer(buf) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", ENC_KEY, iv);
  const encrypted = Buffer.concat([cipher.update(buf), cipher.final()]);
  const tag = cipher.getAuthTag();
  return { encrypted, ivHex: iv.toString("hex"), tagHex: tag.toString("hex") };
}

function decryptBuffer(encBuf, ivHex, tagHex) {
  const tryKey = (k) => {
    const decipher = crypto.createDecipheriv("aes-256-gcm", k, Buffer.from(ivHex, "hex"));
    decipher.setAuthTag(Buffer.from(tagHex, "hex"));
    return Buffer.concat([decipher.update(encBuf), decipher.final()]);
  };
  try {
    return tryKey(ENC_KEY);
  } catch (err) {
    if (PREV_ENC_KEY) {
      try { return tryKey(PREV_ENC_KEY); } catch (_) {}
    }
    if (PREV_ENC_KEY_LEGACY) {
      try { return tryKey(PREV_ENC_KEY_LEGACY); } catch (_) {}
    }
    throw err;
  }
}

function safeVaultPath(storedName) {
  const base = path.basename(String(storedName || ""));
  if (!/^[a-zA-Z0-9._-]+\.enc$/.test(base)) {
    throw new Error("Invalid vault filename");
  }
  const resolved = path.resolve(PRIVATE_UPLOADS_DIR, base);
  if (!resolved.startsWith(PRIVATE_UPLOADS_DIR + path.sep)) {
    throw new Error("Path traversal blocked");
  }
  return resolved;
}

function sanitizeOriginalFilename(filename, fallback = "document.pdf") {
  const base = path.basename(String(filename || fallback)).replace(/[\x00-\x1f\\/:*?"<>|]/g, "_");
  return sanitizeText(base, 120) || fallback;
}

function scanDocumentBuffer(buf) {
  // Heuristic active-content & executable header check (NOT a substitute for real Antivirus)
  if (buf.slice(0, 2).toString("ascii") === "MZ" || buf.slice(0, 4).equals(Buffer.from([0x7f,0x45,0x4c,0x46]))) {
    return false;
  }
  const sample = buf.slice(0, Math.min(buf.length, 256 * 1024)).toString("latin1");
  if (/(\/JavaScript|\/JS\b|\/OpenAction|\/Launch|<script|<\?php)/i.test(sample)) {
    return false;
  }
  return true;
}

const { execFile } = require("child_process");
function getScannerStatus() {
  const clamPath = (process.env.CLAMSCAN_PATH || "").trim();
  const scanUrl = (process.env.MALWARE_SCAN_URL || "").trim();
  if (clamPath && fs.existsSync(clamPath)) return { configured: true, mode: "clamav" };
  if (scanUrl) return { configured: true, mode: "external-av-api" };
  return { configured: false, mode: "heuristic-only" };
}

async function scanQuarantinedFile(quarantinePath, buf) {
  if (!scanDocumentBuffer(buf)) {
    return { clean: false, reason: "heuristic_active_content", scanner: "heuristic" };
  }
  const clamPath = (process.env.CLAMSCAN_PATH || "").trim();
  if (clamPath) {
    if (!fs.existsSync(clamPath)) {
      return { clean: false, scannerUnavailable: true, reason: "clamav_binary_missing", scanner: "clamav" };
    }
    return new Promise((resolve) => {
      execFile(clamPath, ["--no-summary", quarantinePath], { timeout: 15000 }, (err) => {
        if (!err) return resolve({ clean: true, scanner: "clamav" });
        if (err.code === 1) return resolve({ clean: false, reason: "clamav_malware_detected", scanner: "clamav" });
        return resolve({ clean: false, scannerUnavailable: true, reason: "clamav_scan_error", scanner: "clamav" });
      });
    });
  }
  const scanUrl = (process.env.MALWARE_SCAN_URL || "").trim();
  const scanKey = (process.env.MALWARE_SCAN_API_KEY || "").trim();
  if (scanUrl) {
    try {
      const resp = await fetch(scanUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(scanKey ? { Authorization: `Bearer ${scanKey}` } : {})
        },
        body: JSON.stringify({ filename: path.basename(quarantinePath), base64Data: buf.toString("base64") }),
        signal: AbortSignal.timeout(10000)
      });
      if (!resp.ok) return { clean: false, scannerUnavailable: true, reason: "av_api_http_error", scanner: "external-av-api" };
      const data = await resp.json();
      if (data && data.clean === true) return { clean: true, scanner: "external-av-api" };
      return { clean: false, reason: "av_api_malware_detected", scanner: "external-av-api" };
    } catch (_) {
      return { clean: false, scannerUnavailable: true, reason: "av_api_unreachable", scanner: "external-av-api" };
    }
  }
  if (IS_PROD && process.env.ALLOW_NO_AV_SCAN !== "1") {
    return { clean: false, scannerUnavailable: true, reason: "no_real_av_configured", scanner: "none" };
  }
  return { clean: true, scanner: "heuristic-only" };
}

function secureDeleteFile(filePath) {
  try {
    if (fs.existsSync(filePath)) {
      const sz = fs.statSync(filePath).size;
      if (sz > 0) fs.writeFileSync(filePath, crypto.randomBytes(Math.min(sz, 65536)));
      fs.unlinkSync(filePath);
    }
  } catch (_) {}
}

function base32Decode(str) {
  const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const clean = String(str || "").toUpperCase().replace(/[^A-Z2-7]/g, "");
  let bits = 0, val = 0;
  const out = [];
  for (const ch of clean) {
    val = (val << 5) | alpha.indexOf(ch);
    bits += 5;
    if (bits >= 8) {
      out.push((val >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

const usedTotpSteps = new Map();
function verifyTotp(secretBase32, code, subjectKey = "admin") {
  try {
    const cleanCode = String(code || "").replace(/\D/g, "");
    if (cleanCode.length !== 6) return false;
    const key = base32Decode(secretBase32);
    const counter = Math.floor(Date.now() / 1000 / 30);
    for (const delta of [-1, 0, 1]) {
      const step = counter + delta;
      const buf = Buffer.alloc(8);
      buf.writeBigUInt64BE(BigInt(step));
      const hmac = crypto.createHmac("sha1", key).update(buf).digest();
      const offset = hmac[hmac.length - 1] & 0x0f;
      const bin = ((hmac[offset] & 0x7f) << 24) | ((hmac[offset + 1] & 0xff) << 16) | ((hmac[offset + 2] & 0xff) << 8) | (hmac[offset + 3] & 0xff);
      const otp = String(bin % 1000000).padStart(6, "0");
      if (crypto.timingSafeEqual(Buffer.from(otp), Buffer.from(cleanCode))) {
        const lastStep = usedTotpSteps.get(subjectKey);
        if (lastStep !== undefined && step <= lastStep) return false;
        usedTotpSteps.set(subjectKey, step);
        return true;
      }
    }
    return false;
  } catch (_) { return false; }
}

function verifyMagicBytes(buf, ext) {
  if (!Buffer.isBuffer(buf) || buf.length < 8) return false;
  if (ext === ".pdf") return buf.slice(0, 5).toString("ascii") === "%PDF-";
  if (ext === ".png") return buf.slice(0, 8).equals(Buffer.from([0x89,0x50,0x4E,0x47,0x0D,0x0A,0x1A,0x0A]));
  if (ext === ".jpg" || ext === ".jpeg") return buf[0] === 0xFF && buf[1] === 0xD8 && buf[2] === 0xFF;
  return false;
}

function requireOwnerRole(req, res, next) {
  if (!req.admin || req.admin.role !== "owner") {
    return res.status(403).json({ success: false, error: "Forbidden: यह कार्य केवल Owner (मुख्य Admin) कर सकते हैं।" });
  }
  next();
}

async function verifyAdminPasswordAsync(password) {
  if (ADMIN_HASH_STORED) return verifyPasswordAsync(String(password || ""), ADMIN_HASH_STORED);
  if (!ADMIN_HASH) return false;
  const candidate = crypto.scryptSync(String(password || ""), ADMIN_SALT, 32);
  return crypto.timingSafeEqual(ADMIN_HASH, candidate);
}

function verifyAndConsumeCaptcha(captchaId, captchaAnswer) {
  if (!captchaId) return false;
  const entry = captchaStore.get(String(captchaId));
  captchaStore.delete(String(captchaId)); // One-time use
  if (!entry || Date.now() > entry.expiresAt) return false;
  return Number(captchaAnswer) === entry.answer;
}

const requireAdminAuth = asyncHandler(async (req, res, next) => {
  const token = (req.headers.authorization || "").replace(/^Bearer\s+/i, "").trim() || parseCookies(req).suraj_adm_sid || "";
  const tokenKey = token ? hashToken(token) : "";
  const session = tokenKey ? await repo.getSession(tokenKey) : null;
  if (!token || !session || session.subjectType !== "admin" || Date.now() > session.expiresAt) {
    if (tokenKey) {
      adminSessions.delete(tokenKey);
      await repo.deleteSession(tokenKey);
    }
    return res.status(401).json({ success: false, error: "Unauthorized: कृपया पहले Admin Login करें।" });
  }
  if (session.userAgentHash && session.userAgentHash !== getUserAgentHash(req)) {
    adminSessions.delete(tokenKey);
    await repo.deleteSession(tokenKey);
    return res.status(401).json({ success: false, error: "Unauthorized: Session परिवेश बदल गया है। कृपया पुनः लॉगिन करें।" });
  }
  req.admin = { role: session.role || "owner", tokenHash: tokenKey };
  next();
});

const requireCustomerAuth = asyncHandler(async (req, res, next) => {
  const token = (req.headers.authorization || "").replace(/^Bearer\s+/i, "").trim() || parseCookies(req).suraj_cust_sid || "";
  const cust = await verifyCustomerToken(token, req);
  if (!cust) {
    return res.status(401).json({ success: false, error: "Unauthorized: कृपया पहले Customer Login करें।" });
  }
  req.customer = cust;
  next();
});

// Generate One-Time Math CAPTCHA
const captchaRateMap = new Map();
app.get("/api/captcha", (req, res) => {
  const ip = getClientIp(req);
  const now = Date.now();
  const cHits = (captchaRateMap.get(ip) || []).filter((t) => now - t < 60000);
  if (cHits.length >= 30) {
    return res.status(429).json({ success: false, error: "बहुत अधिक CAPTCHA रिक्वेस्ट। कृपया 1 मिनट बाद प्रयास करें।" });
  }
  cHits.push(now);
  setBoundedMap(captchaRateMap, ip, cHits);
  const a = crypto.randomInt(2, 15);
  const b = crypto.randomInt(1, 12);
  const id = crypto.randomBytes(16).toString("hex");
  setBoundedMap(captchaStore, id, { answer: a + b, expiresAt: Date.now() + CAPTCHA_TTL_MS });

  // Prune expired captchas
  for (const [k, v] of captchaStore.entries()) {
    if (Date.now() > v.expiresAt) captchaStore.delete(k);
  }
  res.json({ id, question: `${a} + ${b} = ?` });
});


// CSRF Same-Origin Protection on state-changing API requests
app.use("/api/", (req, res, next) => {
  if (["POST", "PATCH", "PUT", "DELETE"].includes(req.method)) {
    const secFetchSite = String(req.headers["sec-fetch-site"] || "").toLowerCase();
    if (secFetchSite === "cross-site") {
      return res.status(403).json({ success: false, error: "CSRF validation failed: Cross-site request blocked." });
    }
    const origin = req.headers.origin || "";
    const referer = req.headers.referer || "";
    const hostUrl = req.headers.host ? `http://${req.headers.host}` : "";
    const hostHttps = req.headers.host ? `https://${req.headers.host}` : "";
    const normalizeOrigin = (val) => {
      try {
        return new URL(val).origin;
      } catch (_) {
        return "";
      }
    };
    const allowedOriginSet = new Set(
      [...allowedOrigins, hostUrl, hostHttps].map(normalizeOrigin).filter(Boolean)
    );
    const checkOrigin = (val) => {
      if (!val) return true;
      const parsed = normalizeOrigin(val);
      return Boolean(parsed && allowedOriginSet.has(parsed));
    };
    if (!checkOrigin(origin) || !checkOrigin(referer)) {
      return res.status(403).json({ success: false, error: "CSRF validation failed: Invalid origin." });
    }
    const cookies = parseCookies(req);
    const hasAuthCookie = Boolean(cookies.suraj_cust_sid || cookies.suraj_adm_sid);
    const hasBearer = /^Bearer\s+/i.test(req.headers.authorization || "");
    if (hasAuthCookie && !hasBearer) {
      const csrfHdr = req.headers["x-csrf-token"] || "";
      const csrfValid = csrfHdr && cookies.suraj_csrf && csrfHdr.length === cookies.suraj_csrf.length &&
        crypto.timingSafeEqual(Buffer.from(csrfHdr), Buffer.from(cookies.suraj_csrf));
      if (!csrfValid && !origin && !referer) {
        return res.status(403).json({ success: false, error: "CSRF validation failed: Missing origin or CSRF token." });
      }
    }
  }
  next();
});
app.get("/api/csrf-token", (req, res) => {
  const csrf = crypto.randomBytes(16).toString("hex");
  setSessionCookie(res, "suraj_csrf", csrf);
  res.json({ csrfToken: csrf });
});

app.get("/api/health", async (req, res) => {
  const dbHealth = await db.checkPgHealth();
  const statusCode = (IS_PROD && !dbHealth.connected) ? 503 : 200;
  res.status(statusCode).json({
    status: statusCode === 200 ? "ok" : "degraded",
    shop: "Suraj Infotech",
    time: new Date().toISOString(),
    database: dbHealth,
    malwareScanner: getScannerStatus(),
    retentionDays: DOC_RETENTION_DAYS,
    receiptRetentionDays: RECEIPT_RETENTION_DAYS,
    docAdminMaxDownloads: DOC_ADMIN_MAX_DOWNLOADS
  });
});

// ==================== ADMIN AUTH ====================
app.post("/api/admin/login", asyncHandler(async (req, res) => {
  const ip = getClientIp(req);
  const now = Date.now();
  const record = await repo.getLockout("admin_login", ip);

  if (record.lockedUntil && now < record.lockedUntil) {
    return res.status(429).json({
      success: false,
      locked: true,
      error: `3 बार गलत पासवर्ड डालने के कारण Admin Login 6 घंटे के लिए ब्लॉक है। कृपया ${formatRemainingTime(record.lockedUntil - now)} बाद प्रयास करें।`
    });
  }

  const { password, captchaId, captchaAnswer, totpCode } = req.body || {};
  if (!verifyAndConsumeCaptcha(captchaId, captchaAnswer)) {
    return res.status(400).json({
      success: false,
      error: "CAPTCHA गलत या समाप्त हो गया है। कृपया नया गणित हल करें।"
    });
  }

  const totpSecret = (process.env.ADMIN_TOTP_SECRET || "").trim();
  if (IS_PROD && !totpSecret) {
    return res.status(503).json({ success: false, error: "Admin 2FA कॉन्फ़िगर नहीं है।" });
  }
  const isOwner = await verifyAdminPasswordAsync(password);
  const staffPass = IS_PROD ? "" : (process.env.STAFF_PASSWORD || "").trim();
  const staffHashEnv = (process.env.STAFF_PASSWORD_HASH || "").trim();
  const isStaff = staffHashEnv
    ? await verifyPasswordAsync(String(password || ""), staffHashEnv)
    : Boolean(staffPass && password && crypto.timingSafeEqual(
        crypto.createHash("sha256").update(staffPass).digest(),
        crypto.createHash("sha256").update(String(password)).digest()
      ));
  let totpFailed = false;
  if ((isOwner || isStaff) && totpSecret && !verifyTotp(totpSecret, totpCode, isOwner ? "owner" : "staff")) {
    totpFailed = true;
    appendAuditLog("ADMIN_2FA_FAILED", isOwner ? "owner" : "staff", ip);
  }
  if (!totpFailed && (isOwner || isStaff)) {
    const role = isOwner ? "owner" : "staff";
    await repo.clearLockout("admin_login", ip);
    const token = await issueAdminSession(role, req);
    appendAuditLog("ADMIN_LOGIN_SUCCESS", role, ip);
    setSessionCookie(res, "suraj_adm_sid", token);
    return res.json({ success: true, token, role, message: "Admin Login सफल रहा!" });
  }

  const updatedRec = await repo.recordLockoutFailure("admin_login", ip, MAX_ADMIN_ATTEMPTS, LOCKOUT_DURATION_MS);
  appendAuditLog("ADMIN_LOGIN_FAILED", "unknown", ip, { count: updatedRec.count });
  if (updatedRec.lockedUntil && now < updatedRec.lockedUntil) {
    return res.status(429).json({
      success: false,
      locked: true,
      error: "लगातार 3 बार गलत पासवर्ड डालने के कारण आपका Admin Login 6 घंटे के लिए ब्लॉक कर दिया गया है।"
    });
  }

  return res.status(401).json({
    success: false,
    error: `गलत Admin पासवर्ड${totpFailed ? " या 2FA कोड" : ""}! आपके पास केवल ${Math.max(0, MAX_ADMIN_ATTEMPTS - updatedRec.count)} प्रयास बचे हैं।`
  });
}));


app.get("/api/admin/session", asyncHandler(async (req, res) => {
  const token = (req.headers.authorization || "").replace(/^Bearer\s+/i, "").trim() || parseCookies(req).suraj_adm_sid || "";
  const tokenKey = token ? hashToken(token) : "";
  const session = tokenKey ? await repo.getSession(tokenKey) : null;
  if (!token || !session || session.subjectType !== "admin" || Date.now() > session.expiresAt) {
    return res.json({ authenticated: false, role: null });
  }
  if (session.userAgentHash && session.userAgentHash !== getUserAgentHash(req)) {
    return res.json({ authenticated: false, role: null });
  }
  res.json({ authenticated: true, role: session.role || "owner" });
}));

app.post("/api/admin/logout", asyncHandler(async (req, res) => {
  const token = (req.headers.authorization || "").replace(/^Bearer\s+/i, "").trim() || parseCookies(req).suraj_adm_sid || "";
  if (token) {
    const tokenHash = hashToken(token);
    adminSessions.delete(tokenHash);
    await repo.deleteSession(tokenHash);
  }
  clearSessionCookie(res, "suraj_adm_sid");
  res.json({ success: true });
}));

// ==================== CUSTOMER AUTH (IP + Phone Lockout + CAPTCHA) ====================
const registerRateMap = new Map();
app.post("/api/customer/register", asyncHandler(async (req, res) => {
  const ip = getClientIp(req);
  const { name, phone, password, captchaId, captchaAnswer, consent } = req.body || {};
  if (consent !== true) {
    return res.status(400).json({ success: false, error: "कृपया आगे बढ़ने से पहले प्राइवेसी पॉलिसी सहमति बॉक्स पर टिक करें।" });
  }
  if (!verifyAndConsumeCaptcha(captchaId, captchaAnswer)) {
    return res.status(400).json({ success: false, error: "CAPTCHA गलत है। कृपया सही उत्तर लिखें।" });
  }

  const cleanName = sanitizeText(name, 80);
  const cleanPhone = extractGenuineIndianPhone(phone);
  const cleanPass = String(password || "");

  const isStrongCustPw = cleanPass.length >= 8 && /[a-zA-Z]/.test(cleanPass) && /[0-9!@#$%^&*()_+=\-]/.test(cleanPass);
  if (cleanName.length < 2 || !cleanPhone || !isStrongCustPw) {
    return res.status(400).json({
      success: false,
      error: "कृपया सही नाम, 10-अंकों का मोबाइल नंबर (6-9 से शुरू) और कम से कम 8 अक्षर का मजबूत पासवर्ड डालें (जिसमें अक्षर व नंबर/चिह्न हों)।"
    });
  }

  if (await repo.findCustomerByPhone(cleanPhone)) {
    return res.status(409).json({
      success: false,
      error: "यह मोबाइल नंबर पहले से रजिस्टर्ड है। कृपया Login करें।"
    });
  }
  const regRate = await repo.consumeRateLimit(`register:${ip}`, 3600000, 5);
  if (!regRate.allowed) {
    return res.status(429).json({
      success: false,
      error: "एक घंटे में बहुत अधिक अकाउंट बनाए गए हैं। कृपया बाद में प्रयास करें।"
    });
  }

  const customer = {
    id: `cust_${crypto.randomUUID()}`,
    name: cleanName,
    phone: cleanPhone,
    passwordHash: await hashPasswordAsync(cleanPass),
    consentAcceptedAt: new Date().toISOString(),
    createdAt: new Date().toISOString()
  };
  const regResult = await repo.createCustomer(customer);
  if (regResult.duplicate) {
    return res.status(409).json({
      success: false,
      error: "यह मोबाइल नंबर पहले से रजिस्टर्ड है। कृपया Login करें।"
    });
  }

  appendAuditLog("CUSTOMER_REGISTER", cleanPhone, ip, { id: customer.id });
  const token = await issueCustomerSession(regResult.customer, req);
  setSessionCookie(res, "suraj_cust_sid", token);
  res.status(201).json({
    success: true,
    token,
    customer: { name: customer.name, phone: customer.phone },
    message: "Customer Account सफलतापूर्वक बन गया!"
  });
}));

app.post("/api/customer/login", asyncHandler(async (req, res) => {
  const ip = getClientIp(req);
  const cleanPhone = String((req.body && req.body.phone) || "").replace(/\D/g, "").slice(-10);
  const phoneKey = cleanPhone ? `${ip}:${cleanPhone}` : "";
  const now = Date.now();

  for (const key of [ip, phoneKey].filter(Boolean)) {
    const rec = await repo.getLockout("customer_login", key);
    if (rec.lockedUntil && now < rec.lockedUntil) {
      return res.status(429).json({
        success: false,
        locked: true,
        error: `5 बार गलत जानकारी डालने के कारण Customer Login 30 मिनट के लिए ब्लॉक है। कृपया ${formatRemainingTime(rec.lockedUntil - now)} बाद प्रयास करें।`
      });
    }
  }

  const { password, captchaId, captchaAnswer } = req.body || {};
  if (!verifyAndConsumeCaptcha(captchaId, captchaAnswer)) {
    return res.status(400).json({ success: false, error: "CAPTCHA गलत है। कृपया नया गणित हल करें।" });
  }

  const found = await repo.findCustomerByPhone(cleanPhone);

  if (found && (await verifyPasswordAsync(String(password || ""), found.passwordHash))) {
    await repo.clearLockout("customer_login", ip);
    if (phoneKey) await repo.clearLockout("customer_login", phoneKey);
    appendAuditLog("CUSTOMER_LOGIN_SUCCESS", cleanPhone, ip);
    const token = await issueCustomerSession(found, req);
    setSessionCookie(res, "suraj_cust_sid", token);
    return res.json({
      success: true,
      token,
      mustChangePassword: Boolean(found.mustChangePassword),
      customer: { name: found.name, phone: found.phone },
      message: "Customer Login सफल रहा!"
    });
  }

  let lockedNow = false;
  let minLeft = MAX_CUSTOMER_LOGIN_ATTEMPTS;
  for (const key of [ip, phoneKey].filter(Boolean)) {
    const rec = await repo.recordLockoutFailure("customer_login", key, MAX_CUSTOMER_LOGIN_ATTEMPTS, CUSTOMER_LOCKOUT_DURATION_MS);
    if (rec.lockedUntil && now < rec.lockedUntil) lockedNow = true;
    minLeft = Math.min(minLeft, Math.max(0, MAX_CUSTOMER_LOGIN_ATTEMPTS - rec.count));
  }
  appendAuditLog("CUSTOMER_LOGIN_FAILED", cleanPhone || "unknown", ip, { locked: lockedNow });

  if (lockedNow) {
    return res.status(429).json({
      success: false,
      locked: true,
      error: "5 बार गलत मोबाइल नंबर या पासवर्ड डालने के कारण आपका Customer Login 30 मिनट के लिए ब्लॉक कर दिया गया है।"
    });
  }

  return res.status(401).json({
    success: false,
    error: `गलत मोबाइल नंबर या पासवर्ड! आपके पास ${minLeft} प्रयास बचे हैं (इसके बाद 30 मिनट का लॉक लगेगा)।`
  });
}));

app.post("/api/customer/logout", asyncHandler(async (req, res) => {
  const token = (req.headers.authorization || "").replace(/^Bearer\s+/i, "").trim() || parseCookies(req).suraj_cust_sid || "";
  const cust = await verifyCustomerToken(token, req);
  if (token) await repo.deleteSession(hashToken(token));
  if (cust) {
    await repo.updateCustomerSession(cust.phone, "");
    await repo.deleteSessionsBySubject("customer", cust.id);
  }
  clearSessionCookie(res, "suraj_cust_sid");
  res.json({ success: true });
}));

app.get("/api/customer/profile", requireCustomerAuth, asyncHandler(async (req, res) => {
  const cust = await repo.findCustomerByPhone(req.customer.phone);
  if (!cust) return res.status(404).json({ success: false, error: "Customer not found" });
  res.json({
    success: true,
    customer: { id: cust.id, name: cust.name, phone: cust.phone, createdAt: cust.createdAt }
  });
}));

app.get("/api/customer/inquiries", requireCustomerAuth, asyncHandler(async (req, res) => {
  const mine = await repo.listCustomerInquiries(req.customer.id, req.customer.phone);
  res.json({ success: true, customer: req.customer, data: mine });
}));

// ==================== INQUIRIES ====================
app.get("/api/inquiries", requireAdminAuth, asyncHandler(async (req, res) => {
  const page = Math.max(1, parseInt(req.query.page, 10) || 1);
  const limit = Math.min(200, Math.max(1, parseInt(req.query.limit, 10) || 200));
  const result = await repo.listAdminInquiries({ page, limit });
  res.json({ success: true, total: result.total, page, limit, data: result.data });
}));

// ==================== EDITABLE SHOP RATE LIST ====================
app.get("/api/rates", asyncHandler(async (req, res) => {
  const items = await repo.listRateItems();
  const catMap = new Map();
  for (const item of items) {
    if (!catMap.has(item.categoryId)) {
      catMap.set(item.categoryId, {
        categoryId: item.categoryId,
        categoryTitle: item.categoryTitle,
        items: []
      });
    }
    catMap.get(item.categoryId).items.push(item);
  }
  const categories = Array.from(catMap.values()).sort((a, b) => a.categoryId - b.categoryId);
  res.json({ success: true, items, categories });
}));

app.post("/api/admin/rates", requireAdminAuth, requireOwnerRole, asyncHandler(async (req, res) => {
  const { categoryId, categoryTitle, serviceName, priceText, sortOrder } = req.body || {};
  const cleanName = sanitizeText(serviceName, 180);
  const cleanPrice = sanitizeText(priceText, 80);
  if (!cleanName || !cleanPrice) {
    return res.status(400).json({ success: false, error: "सेवा का नाम और नया रेट दोनों लिखें।" });
  }
  const catId = Math.max(1, Math.min(99, parseInt(categoryId, 10) || 1));
  const cleanCatTitle = sanitizeText(categoryTitle, 180);
  const item = await repo.upsertRateItem({
    categoryId: catId,
    categoryTitle: cleanCatTitle,
    serviceName: cleanName,
    priceText: cleanPrice,
    sortOrder: parseInt(sortOrder, 10) || 99,
    updatedBy: req.adminRole || "admin"
  });
  await repo.appendAuditLog("RATE_ITEM_CREATED", req.adminRole || "admin", getClientIp(req), { id: item.id, serviceName: item.serviceName, priceText: item.priceText });
  res.status(201).json({ success: true, data: item });
}));

app.patch("/api/admin/rates/:id", requireAdminAuth, requireOwnerRole, asyncHandler(async (req, res) => {
  const id = sanitizeText(req.params.id, 64);
  if (!/^[a-zA-Z0-9_-]+$/.test(id)) {
    return res.status(400).json({ success: false, error: "अमान्य Rate ID।" });
  }
  const { categoryId, categoryTitle, serviceName, priceText, sortOrder } = req.body || {};
  const cleanName = sanitizeText(serviceName, 180);
  const cleanPrice = sanitizeText(priceText, 80);
  if (!cleanName || !cleanPrice) {
    return res.status(400).json({ success: false, error: "सेवा का नाम और रेट दोनों खाली नहीं हो सकते।" });
  }
  const existing = (await repo.listRateItems()).find((x) => x.id === id);
  if (!existing) {
    return res.status(404).json({ success: false, error: "Rate item नहीं मिला।" });
  }
  const item = await repo.upsertRateItem({
    id,
    categoryId: categoryId !== undefined ? Number(categoryId) : existing.categoryId,
    categoryTitle: sanitizeText(categoryTitle, 180) || existing.categoryTitle,
    serviceName: cleanName,
    priceText: cleanPrice,
    sortOrder: sortOrder !== undefined ? Number(sortOrder) : existing.sortOrder,
    updatedBy: req.adminRole || "admin"
  });
  await repo.appendAuditLog("RATE_ITEM_UPDATED", req.adminRole || "admin", getClientIp(req), { id: item.id, serviceName: item.serviceName, priceText: item.priceText });
  res.json({ success: true, data: item });
}));

app.delete("/api/admin/rates/:id", requireAdminAuth, requireOwnerRole, asyncHandler(async (req, res) => {
  const id = sanitizeText(req.params.id, 64);
  if (!/^[a-zA-Z0-9_-]+$/.test(id)) {
    return res.status(400).json({ success: false, error: "अमान्य Rate ID।" });
  }
  const deleted = await repo.deleteRateItem(id);
  if (!deleted) {
    return res.status(404).json({ success: false, error: "Rate item नहीं मिला।" });
  }
  await repo.appendAuditLog("RATE_ITEM_DELETED", req.adminRole || "owner", getClientIp(req), { id });
  res.json({ success: true, deletedId: id });
}));

// ==================== REAL SHOP PRODUCT PHOTO UPLOAD (ACCESSORIES & WEDDING CARDS) ====================
app.get("/api/shop-products", asyncHandler(async (req, res) => {
  const list = await repo.listShopProducts();
  res.json({ success: true, data: list });
}));

app.post("/api/admin/shop-products", requireAdminAuth, requireOwnerRole, asyncHandler(async (req, res) => {
  const { category, name, replaceIndex, filename, base64Data } = req.body || {};
  const validCats = new Set(["accCatalogGrid", "weddingCatalogGrid"]);
  if (!validCats.has(category)) {
    return res.status(400).json({ success: false, error: "कृपया Mobile Accessories या Wedding Card Printing श्रेणी चुनें।" });
  }
  const cleanName = sanitizeText(name, 100);
  if (!cleanName) {
    return res.status(400).json({ success: false, error: "कृपया प्रोडक्ट या कार्ड का नाम लिखें।" });
  }
  const ext = path.extname(String(filename || "")).toLowerCase();
  if (![".jpg", ".jpeg", ".png", ".webp"].includes(ext)) {
    return res.status(400).json({ success: false, error: "केवल JPG, JPEG, PNG या WEBP फोटो ही मान्य हैं।" });
  }
  const cleanB64 = String(base64Data || "").replace(/^data:[^;]+;base64,/, "");
  const buf = Buffer.from(cleanB64, "base64");
  if (!buf.length || buf.length > 2 * 1024 * 1024) {
    return res.status(400).json({ success: false, error: "फोटो का आकार अधिकतम 2 MB हो सकता है।" });
  }
  const isWebp = buf.length >= 12 && buf.slice(0, 4).toString("ascii") === "RIFF" && buf.slice(8, 12).toString("ascii") === "WEBP";
  const validImg = ext === ".webp" ? isWebp : verifyMagicBytes(buf, ext);
  if (!validImg) {
    return res.status(400).json({ success: false, error: "अमान्य इमेज फ़ाइल अस्वीकार कर दी गई।" });
  }
  const qPath = path.join(QUARANTINE_DIR, `${crypto.randomUUID()}${ext}.quarantine`);
  fs.writeFileSync(qPath, buf, { mode: 0o600 });
  try {
    const scanRes = await scanQuarantinedFile(qPath, buf);
    if (scanRes.scannerUnavailable) {
      return res.status(503).json({ success: false, error: "Malware स्कैनिंग सेवा उपलब्ध नहीं है।" });
    }
    if (!scanRes.clean) {
      appendAuditLog("SHOP_PRODUCT_MALWARE_BLOCKED", req.admin.role, getClientIp(req), { reason: scanRes.reason });
      return res.status(400).json({ success: false, error: "संदिग्ध या असुरक्षित इमेज फ़ाइल अस्वीकार कर दी गई।" });
    }
  } finally {
    secureDeleteFile(qPath);
  }
  const id = `prod_${Date.now()}_${crypto.randomBytes(3).toString("hex")}`;
  const storedFile = `${id}${ext}`;
  fs.writeFileSync(path.join(PUBLIC_PRODUCT_UPLOADS_DIR, storedFile), buf, { mode: 0o644 });
  const rIdx = (replaceIndex !== undefined && replaceIndex !== "" && Number.isInteger(Number(replaceIndex)) && Number(replaceIndex) >= 0) ? Number(replaceIndex) : null;
  const item = {
    id,
    category,
    name: cleanName,
    replaceIndex: rIdx,
    img: `uploads/products/${storedFile}`,
    storedFile,
    createdAt: new Date().toISOString()
  };
  const { item: savedItem, removedFile } = await repo.createShopProduct(item);
  if (removedFile) {
    const fp = path.join(PUBLIC_PRODUCT_UPLOADS_DIR, path.basename(removedFile));
    if (fs.existsSync(fp)) try { fs.unlinkSync(fp); } catch (_) {}
  }
  appendAuditLog("SHOP_PRODUCT_UPLOADED", req.admin.role, getClientIp(req), { id, category, name: cleanName });
  res.status(201).json({ success: true, data: savedItem });
}));

app.delete("/api/admin/shop-products/:id", requireAdminAuth, requireOwnerRole, asyncHandler(async (req, res) => {
  const item = await repo.deleteShopProduct(req.params.id);
  if (!item) return res.status(404).json({ success: false, error: "Product not found" });
  if (item.storedFile) {
    const fp = path.join(PUBLIC_PRODUCT_UPLOADS_DIR, path.basename(item.storedFile));
    if (fs.existsSync(fp)) try { fs.unlinkSync(fp); } catch (_) {}
  }
  appendAuditLog("SHOP_PRODUCT_DELETED", req.admin.role, getClientIp(req), { id: item.id, name: item.name });
  res.json({ success: true });
}));

// ==================== SURAJ INFOTECH NOTICE BOARD (TEXT + IMAGE) ====================
app.get("/api/notices", asyncHandler(async (req, res) => {
  const list = readJson(NOTICES_FILE, []);
  const sorted = Array.isArray(list)
    ? [...list].sort((a, b) => String(b.createdAt || "").localeCompare(String(a.createdAt || "")))
    : [];
  res.json({ success: true, data: sorted });
}));

app.post("/api/admin/notices", requireAdminAuth, requireOwnerRole, asyncHandler(async (req, res) => {
  const { title, lastDate, documentsRequired, description, filename, base64Data } = req.body || {};
  const cleanTitle = sanitizeText(title, 150);
  const cleanLastDate = sanitizeText(lastDate, 60);
  const cleanDocs = sanitizeText(documentsRequired, 600);
  const cleanDesc = sanitizeText(description, 1000);
  const hasImage = Boolean(filename && base64Data);
  if (!cleanTitle) {
    return res.status(400).json({ success: false, error: "कृपया फॉर्म या नोटिस का शीर्षक लिखें।" });
  }
  if (!cleanDocs && !cleanDesc && !hasImage) {
    return res.status(400).json({ success: false, error: "कृपया आवश्यक दस्तावेज़/विवरण लिखें या नोटिस की इमेज अपलोड करें।" });
  }
  let imgPath = "";
  let storedFile = "";
  if (hasImage) {
    const ext = path.extname(String(filename || "")).toLowerCase();
    if (![".jpg", ".jpeg", ".png", ".webp"].includes(ext)) {
      return res.status(400).json({ success: false, error: "केवल JPG, JPEG, PNG या WEBP इमेज ही मान्य हैं।" });
    }
    const cleanB64 = String(base64Data || "").replace(/^data:[^;]+;base64,/, "");
    const buf = Buffer.from(cleanB64, "base64");
    if (!buf.length || buf.length > 2 * 1024 * 1024) {
      return res.status(400).json({ success: false, error: "इमेज का आकार अधिकतम 2 MB हो सकता है।" });
    }
    const isWebp = buf.length >= 12 && buf.slice(0, 4).toString("ascii") === "RIFF" && buf.slice(8, 12).toString("ascii") === "WEBP";
    const validImg = ext === ".webp" ? isWebp : verifyMagicBytes(buf, ext);
    if (!validImg) {
      return res.status(400).json({ success: false, error: "अमान्य इमेज फ़ाइल अस्वीकार कर दी गई।" });
    }
    const qPath = path.join(QUARANTINE_DIR, `${crypto.randomUUID()}${ext}.quarantine`);
    fs.writeFileSync(qPath, buf, { mode: 0o600 });
    try {
      const scanRes = await scanQuarantinedFile(qPath, buf);
      if (scanRes.scannerUnavailable) {
        return res.status(503).json({ success: false, error: "Malware स्कैनिंग सेवा उपलब्ध नहीं है।" });
      }
      if (!scanRes.clean) {
        appendAuditLog("NOTICE_IMAGE_MALWARE_BLOCKED", req.admin.role, getClientIp(req), { reason: scanRes.reason });
        return res.status(400).json({ success: false, error: "संदिग्ध या असुरक्षित इमेज फ़ाइल अस्वीकार कर दी गई।" });
      }
    } finally {
      secureDeleteFile(qPath);
    }
    const fileId = `ntc_${Date.now()}_${crypto.randomBytes(3).toString("hex")}`;
    storedFile = `${fileId}${ext}`;
    fs.writeFileSync(path.join(PUBLIC_NOTICE_UPLOADS_DIR, storedFile), buf, { mode: 0o644 });
    imgPath = `uploads/notices/${storedFile}`;
  }
  const notice = {
    id: `ntc_${Date.now()}_${crypto.randomBytes(3).toString("hex")}`,
    title: cleanTitle,
    lastDate: cleanLastDate,
    documentsRequired: cleanDocs,
    description: cleanDesc,
    img: imgPath,
    storedFile,
    createdAt: new Date().toISOString()
  };
  const existing = readJson(NOTICES_FILE, []);
  const nextList = Array.isArray(existing) ? [notice, ...existing] : [notice];
  writeJsonAtomic(NOTICES_FILE, nextList);
  appendAuditLog("NOTICE_PUBLISHED", req.admin.role, getClientIp(req), { id: notice.id, title: cleanTitle, hasImage });
  res.status(201).json({ success: true, data: notice });
}));

app.delete("/api/admin/notices/:id", requireAdminAuth, requireOwnerRole, asyncHandler(async (req, res) => {
  const existing = readJson(NOTICES_FILE, []);
  const list = Array.isArray(existing) ? existing : [];
  const idx = list.findIndex((n) => n && n.id === req.params.id);
  if (idx === -1) return res.status(404).json({ success: false, error: "Notice not found" });
  const [removed] = list.splice(idx, 1);
  writeJsonAtomic(NOTICES_FILE, list);
  if (removed && removed.storedFile) {
    const fp = path.join(PUBLIC_NOTICE_UPLOADS_DIR, path.basename(removed.storedFile));
    if (fs.existsSync(fp)) try { fs.unlinkSync(fp); } catch (_) {}
  }
  appendAuditLog("NOTICE_DELETED", req.admin.role, getClientIp(req), { id: removed.id, title: removed.title });
  res.json({ success: true });
}));

app.post("/api/customer/enquiry", requireCustomerAuth, asyncHandler(async (req, res) => {
  const { service, quantity, expectedPrice, address, message } = req.body || {};
  const cleanService = sanitizeText(service, 120);
  const cleanMsg = sanitizeText(message, 500);
  if (!cleanService) {
    return res.status(400).json({ success: false, error: "कृपया सेवा या प्रोडक्ट का नाम लिखें।" });
  }
  if (quantity !== undefined && quantity !== null && String(quantity).trim() !== "") {
    const numQty = Number(quantity);
    if (!Number.isInteger(numQty) || numQty < 1 || numQty > 10000) {
      return res.status(400).json({ success: false, error: "मात्रा (Quantity) 1 से 10000 के बीच होनी चाहिए।" });
    }
  }
  const cleanQty = Math.min(10000, Math.max(1, parseInt(quantity, 10) || 1));
  const newInquiry = {
    id: `inq_${Date.now()}_${crypto.randomBytes(3).toString("hex")}`,
    customerId: req.customer.id,
    name: req.customer.name,
    phone: req.customer.phone,
    altPhone: "",
    service: cleanService,
    productCategory: "",
    productName: cleanService,
    productId: "",
    productImage: "",
    quantity: cleanQty,
    expectedPrice: sanitizeText(expectedPrice, 60),
    address: sanitizeText(address, 250),
    enquiryDate: new Date().toISOString().slice(0, 10),
    message: cleanMsg,
    status: "Pending",
    orderStatus: "New Enquiry",
    consentAcceptedAt: new Date().toISOString(),
    createdAt: new Date().toISOString()
  };
  const result = await repo.createInquiry(newInquiry);
  if (result.duplicate) {
    return res.status(409).json({
      success: false,
      duplicate: true,
      error: "यह Enquiry कुछ ही सेकंड पहले सबमिट की जा चुकी है (Duplicate prevented)।"
    });
  }
  appendAuditLog("CUSTOMER_QUICK_ENQUIRY", req.customer.phone, getClientIp(req), { id: result.data.id, service: cleanService });
  res.status(201).json({
    success: true,
    message: "आपकी Enquiry सफलतापूर्वक Admin Dashboard पर भेज दी गई है!",
    data: result.data
  });
}));

app.post("/api/inquiries/whatsapp", requireCustomerAuth, asyncHandler(async (req, res) => {
  const { service, message } = req.body || {};
  const cleanService = sanitizeText(service || "General Inquiry", 60) || "General Inquiry";
  const cleanMsg = sanitizeText(message || "Product Enquiry के माध्यम से संपर्क किया गया", 250);
  const nowIso = new Date().toISOString();
  const newInquiry = {
    id: `INQ-WA-${Date.now()}-${crypto.randomBytes(2).toString("hex")}`,
    customerId: req.customer.id,
    name: req.customer.name,
    phone: req.customer.phone,
    service: `Product Enquiry: ${cleanService}`,
    message: cleanMsg,
    channel: "WhatsApp",
    status: "Pending",
    orderStatus: "New Enquiry",
    consentGiven: true,
    consentAcceptedAt: nowIso,
    createdAt: nowIso
  };
  const result = await repo.createInquiry(newInquiry);
  if (result.duplicate) {
    return res.status(409).json({
      success: false,
      duplicate: true,
      error: "यह WhatsApp Enquiry कुछ ही सेकंड पहले दर्ज की जा चुकी है।"
    });
  }
  appendAuditLog("WHATSAPP_INQUIRY_CREATED", req.customer.phone, getClientIp(req), { service: cleanService });
  res.status(201).json({ success: true, data: result.data });
}));

app.post("/api/inquiries", requireCustomerAuth, asyncHandler(async (req, res) => {
  const ip = getClientIp(req);
  const now = Date.now();
  const attemptsMap = readJson(INQUIRY_LOCK_FILE, {});
  const record = attemptsMap[ip] || { count: 0, lockedUntil: 0 };

  if (record.lockedUntil && now < record.lockedUntil) {
    return res.status(429).json({
      success: false,
      locked: true,
      error: `गलत जानकारी डालने के कारण Inquiry फॉर्म 6 घंटे के लिए ब्लॉक है। कृपया ${formatRemainingTime(record.lockedUntil - now)} बाद प्रयास करें।`
    });
  }
  if (record.lockedUntil && now >= record.lockedUntil) {
    record.count = 0;
    record.lockedUntil = 0;
  }

  const {
    name, phone, altPhone, service, message, captchaId, captchaAnswer, consent,
    productCategory, productName, productId, productImage, quantity, expectedPrice, address, enquiryDate
  } = req.body || {};
  if (consent !== true) {
    return res.status(400).json({ success: false, error: "कृपया Inquiry भेजने से पहले प्राइवेसी पॉलिसी सहमति बॉक्स पर टिक करें।" });
  }
  if (!verifyAndConsumeCaptcha(captchaId, captchaAnswer)) {
    return res.status(400).json({
      success: false,
      error: "CAPTCHA गलत है। कृपया सही गणित उत्तर लिखें।"
    });
  }

  const cleanAltPhone = altPhone ? extractGenuineIndianPhone(altPhone) : "";
  if (altPhone && String(altPhone).trim() && !cleanAltPhone) {
    return res.status(400).json({ success: false, error: "कृपया सही 10-अंकों का वैकल्पिक भारतीय मोबाइल नंबर डालें।" });
  }
  let cleanProdImg = "";
  if (typeof productImage === "string" && productImage.trim()) {
    const rawImg = productImage.trim();
    if (/^(images|uploads\/products)\/[a-zA-Z0-9._-]+\.(jpg|jpeg|png|webp)$/i.test(rawImg)) {
      cleanProdImg = rawImg;
    } else if (/^data:image\/(png|jpeg|jpg|webp);base64,[A-Za-z0-9+/=]+$/.test(rawImg) && rawImg.length <= 450000) {
      cleanProdImg = rawImg;
    }
  }
  if (quantity !== undefined && quantity !== null && String(quantity).trim() !== "") {
    const numQty = Number(quantity);
    if (!Number.isInteger(numQty) || numQty < 1 || numQty > 10000) {
      return res.status(400).json({ success: false, error: "मात्रा (Quantity) 1 से 10000 के बीच होनी चाहिए।" });
    }
  }
  const cleanQty = Math.min(10000, Math.max(1, parseInt(quantity, 10) || 1));
  const cleanCat = sanitizeText(productCategory, 80);
  const cleanProdName = sanitizeText(productName, 120);
  const cleanProdId = sanitizeText(productId, 40);
  const cleanPrice = sanitizeText(expectedPrice, 60);
  const cleanAddr = sanitizeText(address, 250);
  const cleanDate = /^\d{4}-\d{2}-\d{2}$/.test(String(enquiryDate || "").trim()) ? String(enquiryDate).trim() : new Date().toISOString().slice(0, 10);
  const cleanService = sanitizeText(service || (cleanCat && cleanProdName ? `${cleanCat}: ${cleanProdName}` : cleanProdName), 120);
  const isInvalid = !cleanService;

  if (isInvalid) {
    record.count = (record.count || 0) + 1;
    if (record.count >= MAX_INQUIRY_INVALID_ATTEMPTS) {
      record.lockedUntil = now + LOCKOUT_DURATION_MS;
      attemptsMap[ip] = record;
      writeJsonAtomic(INQUIRY_LOCK_FILE, attemptsMap);
      return res.status(429).json({
        success: false,
        locked: true,
        error: "2 बार गलत जानकारी डालने के कारण आपका Inquiry फॉर्म 6 घंटे के लिए लॉक कर दिया गया है।"
      });
    }

    attemptsMap[ip] = record;
    writeJsonAtomic(INQUIRY_LOCK_FILE, attemptsMap);
    return res.status(400).json({
      success: false,
      error: `गलत जानकारी! कृपया सही नाम, 10-अंकों का मोबाइल नंबर (6-9 से शुरू) और सेवा चुनें। (${MAX_INQUIRY_INVALID_ATTEMPTS - record.count} प्रयास बचा है, फिर 6 घंटे का लॉक लगेगा)`
    });
  }

  delete attemptsMap[ip];
  writeJsonAtomic(INQUIRY_LOCK_FILE, attemptsMap);

  const newInquiry = {
    id: `inq_${Date.now()}_${crypto.randomBytes(3).toString("hex")}`,
    customerId: req.customer.id,
    name: sanitizeText(name, 80) || req.customer.name,
    phone: req.customer.phone,
    altPhone: cleanAltPhone,
    service: cleanService,
    productCategory: cleanCat,
    productName: cleanProdName,
    productId: cleanProdId,
    productImage: cleanProdImg,
    quantity: cleanQty,
    expectedPrice: cleanPrice,
    address: cleanAddr,
    enquiryDate: cleanDate,
    message: sanitizeText(message, 500),
    status: "Pending",
    orderStatus: "New Enquiry",
    consentAcceptedAt: new Date().toISOString(),
    createdAt: new Date().toISOString()
  };

  const result = await repo.createInquiry(newInquiry);
  if (result.duplicate) {
    return res.status(409).json({
      success: false,
      duplicate: true,
      error: "यह ऑर्डर/Enquiry कुछ ही सेकंड पहले सबमिट की जा चुकी है (Duplicate prevented)।"
    });
  }

  // Optional Telegram Bot Notification when configured in .env
  if (process.env.TELEGRAM_BOT_TOKEN && process.env.TELEGRAM_CHAT_ID) {
    try {
      const https = require("https");
      const tgText = [
        "🛒 *New Suraj Infotech Enquiry*",
        `👤 Name: ${newInquiry.name}`,
        `📞 Mobile: ${newInquiry.phone}${newInquiry.altPhone ? ` (Alt: ${newInquiry.altPhone})` : ""}`,
        `📦 Service/Product: ${newInquiry.service}${newInquiry.productId ? ` [${newInquiry.productId}]` : ""}`,
        `🔢 Qty: ${newInquiry.quantity} | 💰 Price Box: ${newInquiry.expectedPrice || "-"}`,
        `📍 Address: ${newInquiry.address || "-"}`,
        `📅 Date: ${newInquiry.enquiryDate}`,
        `💬 Message: ${newInquiry.message || "-"}`
      ].join("\n");
      const bodyStr = JSON.stringify({ chat_id: process.env.TELEGRAM_CHAT_ID, text: tgText });
      const tgReq = https.request({
        hostname: "api.telegram.org",
        path: `/bot${process.env.TELEGRAM_BOT_TOKEN}/sendMessage`,
        method: "POST",
        headers: { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(bodyStr) }
      }, (r) => r.resume());
      tgReq.on("error", () => {});
      tgReq.setTimeout(3000, () => tgReq.destroy());
      tgReq.write(bodyStr);
      tgReq.end();
    } catch (_) {}
  }

  res.status(201).json({
    success: true,
    message: "आपकी Inquiry सफलतापूर्वक सेव हो गई है! Suraj Infotech जल्द संपर्क करेगा।",
    data: result.data
  });
}));

const VALID_ORDER_STATUSES = new Set(["New Enquiry", "Confirmed Order", "Processing", "Ready", "Delivered", "Cancelled"]);

app.patch("/api/inquiries/:id", requireAdminAuth, asyncHandler(async (req, res) => {
  const { id } = req.params;
  const { status, orderStatus } = req.body || {};
  const updatedItem = await repo.updateInquiryStatus(id, {
    status,
    orderStatus,
    validOrderStatuses: VALID_ORDER_STATUSES
  });
  if (!updatedItem) return res.status(404).json({ success: false, error: "Inquiry not found" });
  appendAuditLog("INQUIRY_STATUS_UPDATE", req.admin.role, getClientIp(req), {
    id,
    status: updatedItem.status,
    orderStatus: updatedItem.orderStatus || "New Enquiry"
  });
  res.json({ success: true, data: updatedItem });
}));

app.get("/api/admin/customers", requireAdminAuth, asyncHandler(async (req, res) => {
  const q = sanitizeText(req.query.q || "", 60).toLowerCase();
  const page = Math.max(1, parseInt(req.query.page, 10) || 1);
  const limit = Math.min(100, Math.max(1, parseInt(req.query.limit, 10) || 50));
  const exactPhone = extractGenuineIndianPhone(q) || "";
  const result = await repo.listAdminCustomers({ q, exactPhone, page, limit });
  res.json({
    success: true,
    total: result.total,
    page,
    limit,
    data: result.data
  });
}));

app.delete("/api/inquiries/:id", requireAdminAuth, requireOwnerRole, asyncHandler(async (req, res) => {
  const { id } = req.params;
  const ok = await repo.deleteInquiry(id);
  if (!ok) return res.status(404).json({ success: false, error: "Inquiry not found" });
  appendAuditLog("INQUIRY_DELETE", req.admin.role, getClientIp(req), { id });
  res.json({ success: true });
}));




// ==================== CUSTOMER CHANGE PASSWORD & OTP RESET ====================
const otpStore = new Map();
const otpRateMap = new Map();
const otpPhoneRateMap = new Map();

app.post("/api/customer/change-password", requireCustomerAuth, asyncHandler(async (req, res) => {
  const { currentPassword, newPassword } = req.body || {};
  const cust = await repo.findCustomerByPhone(req.customer.phone);
  if (!cust) return res.status(404).json({ success: false, error: "Customer not found" });
  const ok = await verifyPasswordAsync(String(currentPassword || ""), cust.passwordHash);
  if (!ok) return res.status(401).json({ success: false, error: "वर्तमान पासवर्ड गलत है।" });
  const np = String(newPassword || "");
  if (np.length < 8 || !/[a-zA-Z]/.test(np) || !/[0-9!@#$%^&*()_+=\-]/.test(np)) {
    return res.status(400).json({ success: false, error: "नया पासवर्ड कम से कम 8 अक्षर (अक्षर व नंबर/चिह्न) का हो।" });
  }
  const updated = await repo.updateCustomerPassword(cust.phone, {
    passwordHash: await hashPasswordAsync(np),
    activeSessionId: cust.activeSessionId || "",
    isReset: false
  });
  const newToken = await issueCustomerSession(updated || cust, req);
  setSessionCookie(res, "suraj_cust_sid", newToken);
  appendAuditLog("CUSTOMER_PASSWORD_CHANGED", cust.phone, getClientIp(req));
  res.json({ success: true, token: newToken, message: "आपका पासवर्ड सफलतापूर्वक बदल दिया गया है!" });
}));

app.post("/api/customer/forgot-otp", asyncHandler(async (req, res) => {
  const ip = getClientIp(req);
  const now = Date.now();
  const ipRate = await repo.consumeRateLimit(`otp_ip:${ip}`, 15 * 60 * 1000, 3);
  if (!ipRate.allowed) {
    return res.status(429).json({ success: false, error: "बहुत अधिक OTP अनुरोध। कृपया 15 मिनट बाद प्रयास करें।" });
  }

  const { phone, captchaId, captchaAnswer } = req.body || {};
  if (!verifyAndConsumeCaptcha(captchaId, captchaAnswer)) {
    return res.status(400).json({ success: false, error: "CAPTCHA गलत है।" });
  }
  const cleanPhone = extractGenuineIndianPhone(phone);
  if (!cleanPhone) {
    return res.status(400).json({ success: false, error: "कृपया सही 10-अंकों का मोबाइल नंबर डालें।" });
  }

  const smsUrl = (process.env.SMS_PROVIDER_URL || "").trim();
  const smsKey = (process.env.SMS_API_KEY || "").trim();
  if (IS_PROD && (!smsUrl || !smsKey)) {
    return res.status(503).json({ success: false, error: "SMS OTP सेवा अभी कॉन्फ़िगर नहीं है। कृपया एडमिन से संपर्क करें।" });
  }

  const existingOtp = await repo.getOtp(cleanPhone);
  if (existingOtp && existingOtp.lastSentAt && (now - existingOtp.lastSentAt) < 60 * 1000) {
    return res.status(429).json({ success: false, error: "कृपया नया OTP भेजने से पहले 60 सेकंड प्रतीक्षा करें।" });
  }

  const phoneRate = await repo.consumeRateLimit(`otp_phone:${cleanPhone}`, 15 * 60 * 1000, 3);
  if (!phoneRate.allowed) {
    return res.status(429).json({ success: false, error: "इस नंबर पर बहुत अधिक OTP अनुरोध भेजे गए हैं। कृपया 15 मिनट बाद प्रयास करें।" });
  }

  const cust = await repo.findCustomerByPhone(cleanPhone);
  if (cust) {
    const otp = String(crypto.randomInt(100000, 1000000));
    await repo.saveOtp(cleanPhone, hashToken(otp), now + 5 * 60 * 1000);
    const smsResult = await dispatchSmsOtp(cleanPhone, otp);
    if (smsResult.configured && !smsResult.sent) {
      await repo.deleteOtp(cleanPhone);
      return res.status(502).json({ success: false, error: "SMS OTP भेजने में त्रुटि आई। कृपया पुनः प्रयास करें।" });
    }
    // Never log OTP in console, API responses, or audit logs
    appendAuditLog("CUSTOMER_OTP_REQUESTED", cleanPhone, ip);
  }
  // Always generic response to prevent phone enumeration
  res.json({ success: true, message: "यदि आपका नंबर रजिस्टर्ड है, तो 6-अंकों का OTP भेजा गया है (5 मिनट वैध)।" });
}));

app.post("/api/customer/reset-password", asyncHandler(async (req, res) => {
  const { phone, otp, newPassword } = req.body || {};
  const cleanPhone = extractGenuineIndianPhone(phone);
  if (!cleanPhone) return res.status(400).json({ success: false, error: "कृपया सही 10-अंकों का मोबाइल नंबर डालें।" });
  const entry = await repo.getOtp(cleanPhone);
  if (!entry || Date.now() > entry.expiresAt) {
    await repo.deleteOtp(cleanPhone);
    return res.status(400).json({ success: false, error: "OTP समाप्त हो गया है या अमान्य है।" });
  }
  const attempts = await repo.incrementOtpAttempts(cleanPhone);
  if (attempts > 3) {
    await repo.deleteOtp(cleanPhone);
    return res.status(429).json({ success: false, error: "3 बार गलत OTP डालने के कारण OTP रद्द कर दिया गया।" });
  }
  if (hashToken(String(otp || "").trim()) !== entry.otpHash) {
    return res.status(400).json({ success: false, error: "गलत OTP। कृपया दोबारा जांचें।" });
  }
  const np = String(newPassword || "");
  if (np.length < 8 || !/[a-zA-Z]/.test(np) || !/[0-9!@#$%^&*()_+=\-]/.test(np)) {
    return res.status(400).json({ success: false, error: "नया पासवर्ड कम से कम 8 अक्षर (अक्षर व नंबर/चिह्न) का हो।" });
  }
  await repo.deleteOtp(cleanPhone);
  const updated = await repo.updateCustomerPassword(cleanPhone, {
    passwordHash: await hashPasswordAsync(np),
    activeSessionId: "",
    isReset: true
  });
  if (!updated) return res.status(404).json({ success: false, error: "Account not found" });
  await repo.deleteSessionsBySubject("customer", updated.id);
  const oldKey = activePhoneTokenMap.get(cleanPhone);
  if (oldKey) {
    customerSessions.delete(oldKey);
    activePhoneTokenMap.delete(cleanPhone);
  }
  appendAuditLog("CUSTOMER_OTP_PASSWORD_RESET", cleanPhone, getClientIp(req));
  res.json({ success: true, message: "पासवर्ड सफलतापूर्वक रीसेट हो गया! अब नए पासवर्ड से लॉगिन करें।" });
}));

// ==================== CUSTOMER COMPLAINTS ====================
app.post("/api/customer/complaints", requireCustomerAuth, asyncHandler(async (req, res) => {
  const { subject, description } = req.body || {};
  const cleanSub = sanitizeText(subject, 120);
  const cleanDesc = sanitizeText(description, 800);
  if (cleanSub.length < 3 || cleanDesc.length < 5) {
    return res.status(400).json({ success: false, error: "कृपया विषय और शिकायत का पूरा विवरण लिखें।" });
  }
  const item = {
    id: `cmp_${Date.now()}_${crypto.randomBytes(3).toString("hex")}`,
    customerId: req.customer.id,
    phone: req.customer.phone,
    name: req.customer.name,
    subject: cleanSub,
    description: cleanDesc,
    status: "Open",
    adminNote: "",
    createdAt: new Date().toISOString()
  };
  const saved = await repo.createComplaint(item);
  appendAuditLog("COMPLAINT_CREATED", req.customer.phone, getClientIp(req), { id: saved.id });
  res.status(201).json({ success: true, data: saved });
}));

app.get("/api/customer/complaints", requireCustomerAuth, asyncHandler(async (req, res) => {
  const mine = await repo.listCustomerComplaints(req.customer.id);
  res.json({ success: true, data: mine });
}));

app.get("/api/admin/documents", requireAdminAuth, requireOwnerRole, asyncHandler(async (req, res) => {
  const all = await repo.listAdminDocuments(200, DOC_ADMIN_MAX_DOWNLOADS);
  res.json({ success: true, data: all });
}));

app.get("/api/admin/complaints", requireAdminAuth, asyncHandler(async (req, res) => {
  const all = await repo.listAdminComplaints();
  res.json({ success: true, data: all });
}));

app.patch("/api/admin/complaints/:id", requireAdminAuth, asyncHandler(async (req, res) => {
  const { status, adminNote } = req.body || {};
  const updated = await repo.updateComplaint(req.params.id, {
    status: ["Open", "In Progress", "Resolved"].includes(status) ? status : undefined,
    adminNote: adminNote !== undefined ? sanitizeText(adminNote, 300) : undefined
  });
  if (!updated) return res.status(404).json({ success: false, error: "Complaint not found" });
  appendAuditLog("COMPLAINT_UPDATED", req.admin.role, getClientIp(req), { id: req.params.id, status: updated.status });
  res.json({ success: true, data: updated });
}));

// ==================== ENCRYPTED DOCUMENTS (UPLOAD & AUTHORIZED DOWNLOAD) ====================
app.post("/api/customer/documents", requireCustomerAuth, asyncHandler(async (req, res) => {
  const upRate = await repo.consumeRateLimit(`doc_upload:${req.customer.id}`, 15 * 60 * 1000, 10);
  if (!upRate.allowed) {
    return res.status(429).json({ success: false, error: "बहुत अधिक दस्तावेज़ अपलोड किए गए हैं। कृपया 15 मिनट बाद प्रयास करें।" });
  }
  const { filename, base64Data } = req.body || {};
  const rawFname = String(filename || "");
  if (rawFname.includes("\0") || /\.(php|phtml|exe|dll|sh|bat|cmd|ps1|js|mjs|html|htm|svg|jsp|asp|aspx)\.(pdf|jpg|jpeg|png)$/i.test(rawFname)) {
    return res.status(400).json({ success: false, error: "अमान्य या संदिग्ध फ़ाइल नाम (Double Extension अस्वीकृत)।" });
  }
  const ext = path.extname(rawFname).toLowerCase();
  if (![".pdf", ".jpg", ".jpeg", ".png"].includes(ext)) {
    return res.status(400).json({ success: false, error: "केवल PDF, JPG, JPEG या PNG फ़ाइलें ही मान्य हैं।" });
  }
  const rawB64 = String(base64Data || "").replace(/^data:[^;]+;base64,/, "");
  const buf = Buffer.from(rawB64, "base64");
  if (!buf.length || buf.length > 2 * 1024 * 1024) {
    return res.status(400).json({ success: false, error: "फ़ाइल 2 MB से कम होनी चाहिए।" });
  }
  if (!verifyMagicBytes(buf, ext)) {
    appendAuditLog("DOCUMENT_TYPE_MISMATCH_BLOCKED", req.customer.phone, getClientIp(req), { ext });
    return res.status(400).json({ success: false, error: "अमान्य फ़ाइल हस्ताक्षर (Magic bytes mismatch)!" });
  }
  const qPath = path.join(QUARANTINE_DIR, `${crypto.randomUUID()}${ext}.quarantine`);
  fs.writeFileSync(qPath, buf, { mode: 0o600 });
  let scanRes;
  try {
    scanRes = await scanQuarantinedFile(qPath, buf);
  } finally {
    secureDeleteFile(qPath);
  }
  if (scanRes.scannerUnavailable) {
    return res.status(503).json({ success: false, error: "Malware स्कैनिंग सेवा अभी उपलब्ध नहीं है।" });
  }
  if (!scanRes.clean) {
    appendAuditLog("DOCUMENT_MALWARE_BLOCKED", req.customer.phone, getClientIp(req), { ext, reason: scanRes.reason });
    return res.status(400).json({ success: false, error: "सुरक्षा जांच विफल: संदिग्ध या असुरक्षित फ़ाइल अस्वीकार कर दी गई!" });
  }
  const { encrypted, ivHex, tagHex } = encryptBuffer(buf);
  const storedName = `${crypto.randomUUID()}${ext}.enc`;
  const encPath = safeVaultPath(storedName);
  fs.writeFileSync(encPath, encrypted, { mode: 0o600 });

  const mimeMap = { ".pdf": "application/pdf", ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg" };
  const docMeta = {
    id: `doc_${Date.now()}_${crypto.randomBytes(3).toString("hex")}`,
    customerId: req.customer.id,
    phone: req.customer.phone,
    direction: "customer_to_admin",
    docType: "upload",
    originalName: sanitizeOriginalFilename(filename, `document${ext}`),
    storedName,
    ext,
    mimeType: mimeMap[ext] || "application/octet-stream",
    sizeBytes: buf.length,
    ivHex,
    tagHex,
    sha256: crypto.createHash("sha256").update(buf).digest("hex"),
    uploadedBy: "customer",
    createdAt: new Date().toISOString()
  };
  try {
    await repo.createDocument(docMeta);
  } catch (err) {
    secureDeleteFile(encPath);
    throw err;
  }
  appendAuditLog("DOCUMENT_UPLOADED", req.customer.phone, getClientIp(req), { id: docMeta.id, sizeBytes: buf.length, scanner: scanRes.scanner });
  res.status(201).json({ success: true, data: { id: docMeta.id, originalName: docMeta.originalName, sizeBytes: docMeta.sizeBytes, createdAt: docMeta.createdAt } });
}));

app.get("/api/customer/documents", requireCustomerAuth, asyncHandler(async (req, res) => {
  const mine = await repo.listCustomerDocuments(req.customer.id, DOC_ADMIN_MAX_DOWNLOADS);
  res.json({ success: true, data: mine });
}));

app.get("/api/customer/receipts", requireCustomerAuth, asyncHandler(async (req, res) => {
  const mine = await repo.listCustomerReceipts(req.customer.phone, req.customer.id, RECEIPT_RETENTION_DAYS);
  res.json({ success: true, data: mine });
}));

app.post("/api/admin/receipts", requireAdminAuth, asyncHandler(async (req, res) => {
  const ip = getClientIp(req);
  const upRate = await repo.consumeRateLimit(`receipt_upload:${req.admin.role}:${ip}`, 15 * 60 * 1000, 30);
  if (!upRate.allowed) {
    return res.status(429).json({ success: false, error: "बहुत अधिक रसीदें अपलोड की गई हैं। कृपया थोड़ी देर बाद प्रयास करें।" });
  }
  const { phone, title, filename, base64Data } = req.body || {};
  const cleanPhone = extractGenuineIndianPhone(phone);
  if (!cleanPhone) {
    return res.status(400).json({ success: false, error: "कृपया सही 10-अंकों का ग्राहक मोबाइल नंबर डालें।" });
  }
  const ext = path.extname(String(filename || "")).toLowerCase();
  if (![".pdf", ".jpg", ".jpeg", ".png"].includes(ext)) {
    return res.status(400).json({ success: false, error: "केवल PDF, JPG, JPEG या PNG फ़ाइलें ही मान्य हैं।" });
  }
  const cleanB64 = String(base64Data || "").replace(/^data:[^;]+;base64,/, "");
  const buf = Buffer.from(cleanB64, "base64");
  if (!buf.length || buf.length > 2 * 1024 * 1024) {
    return res.status(400).json({ success: false, error: "फ़ाइल का आकार अधिकतम 2 MB हो सकता है।" });
  }
  if (!verifyMagicBytes(buf, ext)) {
    return res.status(400).json({ success: false, error: "अमान्य फ़ाइल प्रारूप (Magic bytes mismatch)।" });
  }
  const qPath = path.join(QUARANTINE_DIR, `${crypto.randomUUID()}${ext}.quarantine`);
  fs.writeFileSync(qPath, buf, { mode: 0o600 });
  let scanRes;
  try {
    scanRes = await scanQuarantinedFile(qPath, buf);
  } finally {
    secureDeleteFile(qPath);
  }
  if (scanRes.scannerUnavailable) {
    return res.status(503).json({ success: false, error: "Malware स्कैनिंग सेवा अभी उपलब्ध नहीं है।" });
  }
  if (!scanRes.clean) {
    appendAuditLog("ADMIN_RECEIPT_MALWARE_BLOCKED", req.admin.role, ip, { phone: cleanPhone, reason: scanRes.reason });
    return res.status(400).json({ success: false, error: "सुरक्षा जांच विफल: फ़ाइल में असुरक्षित कोड पाया गया।" });
  }
  const cust = await repo.findCustomerByPhone(cleanPhone);
  const { encrypted, ivHex, tagHex } = encryptBuffer(buf);
  const storedName = `${crypto.randomUUID()}${ext}.enc`;
  const encPath = safeVaultPath(storedName);
  fs.writeFileSync(encPath, encrypted, { mode: 0o600 });
  const mimeMap = { ".pdf": "application/pdf", ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg" };
  const recMeta = {
    id: `REC-${Date.now()}-${crypto.randomBytes(4).toString("hex")}`,
    direction: "admin_to_customer",
    docType: "receipt",
    customerId: cust ? cust.id : null,
    phone: cleanPhone,
    title: sanitizeText(title || "Work Slip / Receipt", 100),
    originalName: sanitizeOriginalFilename(filename, `receipt${ext}`),
    storedName,
    ext,
    mimeType: mimeMap[ext] || "application/octet-stream",
    sizeBytes: buf.length,
    ivHex,
    tagHex,
    sha256: crypto.createHash("sha256").update(buf).digest("hex"),
    uploadedBy: req.admin.role,
    createdAt: new Date().toISOString(),
    expiresAt: new Date(Date.now() + RECEIPT_RETENTION_DAYS * 24 * 60 * 60 * 1000).toISOString()
  };
  try {
    await repo.createDocument(recMeta);
  } catch (err) {
    secureDeleteFile(encPath);
    throw err;
  }
  appendAuditLog("ADMIN_RECEIPT_UPLOADED", req.admin.role, getClientIp(req), { id: recMeta.id, phone: cleanPhone, sizeBytes: buf.length });
  res.status(201).json({ success: true, data: { id: recMeta.id, title: recMeta.title, originalName: recMeta.originalName, phone: recMeta.phone, sizeBytes: recMeta.sizeBytes, createdAt: recMeta.createdAt, expiresAt: recMeta.expiresAt } });
}));

app.get("/api/admin/receipts", requireAdminAuth, asyncHandler(async (req, res) => {
  const all = await repo.listAdminReceipts(200, RECEIPT_RETENTION_DAYS);
  res.json({ success: true, data: all });
}));

app.delete("/api/admin/receipts/:id", requireAdminAuth, requireOwnerRole, asyncHandler(async (req, res) => {
  const doc = await repo.deleteAdminReceipt(req.params.id);
  if (!doc) return res.status(404).json({ success: false, error: "Receipt not found" });
  secureDeleteFile(path.join(PRIVATE_UPLOADS_DIR, path.basename(doc.storedName)));
  appendAuditLog("ADMIN_RECEIPT_DELETED", req.admin.role, getClientIp(req), { id: req.params.id, phone: doc.phone });
  res.json({ success: true });
}));

async function verifyCustomerDocOtp(phone, purpose, cleanOtp) {
  const keys = [`docotp:${purpose}:${phone}`, `docdl:${phone}`];
  for (const k of keys) {
    const rec = await repo.getOtp(k);
    if (rec && Date.now() <= rec.expiresAt && hashToken(cleanOtp) === rec.otpHash) {
      await repo.deleteOtp(k);
      return true;
    }
  }
  return false;
}

const DOC_PW_MAX_ATTEMPTS = 7; // 6 बार से ज़्यादा गलत पासवर्ड पर 15 मिनट लॉक
const DOC_PW_LOCKOUT_MS = 15 * 60 * 1000;

async function verifyCustomerDocPassword(req, cust, rawPass, actionLabel) {
  const pwLock = await repo.getLockout("doc_pw", cust.id);
  if (pwLock && pwLock.lockedUntil && Date.now() < pwLock.lockedUntil) {
    return {
      ok: false,
      status: 429,
      error: "6 बार से अधिक गलत पासवर्ड डालने के कारण आपका दस्तावेज़/रसीद एक्सेस 15 मिनट के लिए लॉक है।"
    };
  }
  const custRec = await repo.findCustomerByPhone(cust.phone);
  if (!rawPass || !custRec || !(await verifyPasswordAsync(String(rawPass), custRec.passwordHash))) {
    const rec = await repo.recordLockoutFailure("doc_pw", cust.id, DOC_PW_MAX_ATTEMPTS, DOC_PW_LOCKOUT_MS);
    if (rec && rec.count >= DOC_PW_MAX_ATTEMPTS) {
      appendAuditLog("CUSTOMER_LOCKED_DOC_PASSWORD", cust.phone, getClientIp(req), { action: actionLabel, minutes: 15 });
      return {
        ok: false,
        status: 429,
        error: "6 बार से अधिक गलत पासवर्ड डालने पर आपका खाता 15 मिनट के लिए लॉक कर दिया गया है।"
      };
    }
    return {
      ok: false,
      status: 401,
      error: `${actionLabel} के लिए सही अकाउंट पासवर्ड डालें।`
    };
  }
  await repo.clearLockout("doc_pw", cust.id);
  return { ok: true };
}

app.delete("/api/customer/documents/:id", requireCustomerAuth, asyncHandler(async (req, res) => {
  const rawPass = (req.body && req.body.password) || req.headers["x-account-password"] || "";
  const pwCheck = await verifyCustomerDocPassword(req, req.customer, rawPass, "दस्तावेज़ डिलीट करने");
  if (!pwCheck.ok) {
    return res.status(pwCheck.status).json({ success: false, error: pwCheck.error });
  }
  const doc = await repo.deleteCustomerDocument(req.params.id, req.customer.id);
  if (!doc) return res.status(404).json({ success: false, error: "Document not found" });
  secureDeleteFile(path.join(PRIVATE_UPLOADS_DIR, path.basename(doc.storedName)));
  appendAuditLog("DOCUMENT_DELETED", req.customer.phone, getClientIp(req), { docId: doc.id });
  res.json({ success: true, message: "पासवर्ड सत्यापित — दस्तावेज़ सुरक्षित रूप से डिलीट कर दिया गया।" });
}));

// DPDP Act 2023 Rights: Export My Data & Delete Account (Consent Withdrawal)
app.get("/api/customer/export-data", requireCustomerAuth, asyncHandler(async (req, res) => {
  const cust = await repo.findCustomerByPhone(req.customer.phone);
  const inquiries = await repo.listCustomerInquiries(req.customer.id, req.customer.phone);
  const complaints = await repo.listCustomerComplaints(req.customer.id);
  const documents = await repo.listCustomerDocuments(req.customer.id, DOC_ADMIN_MAX_DOWNLOADS);
  appendAuditLog("CUSTOMER_DATA_EXPORTED", req.customer.phone, getClientIp(req));
  res.json({
    success: true,
    exportedAt: new Date().toISOString(),
    profile: cust ? { id: cust.id, name: cust.name, phone: cust.phone, createdAt: cust.createdAt, consentAcceptedAt: cust.consentAcceptedAt } : null,
    inquiries,
    complaints,
    documents
  });
}));

app.delete("/api/customer/account", requireCustomerAuth, asyncHandler(async (req, res) => {
  const phone = req.customer.phone;
  const custId = req.customer.id;
  const storedNames = await repo.deleteCustomerAccount(custId, phone);
  for (const sname of storedNames) {
    secureDeleteFile(path.join(PRIVATE_UPLOADS_DIR, path.basename(sname)));
  }
  const oldKey = activePhoneTokenMap.get(phone);
  if (oldKey) { customerSessions.delete(oldKey); activePhoneTokenMap.delete(phone); savePersistentSessions(); }
  clearSessionCookie(res, "suraj_cust_sid");
  appendAuditLog("CUSTOMER_ACCOUNT_DELETED", phone, getClientIp(req));
  res.json({ success: true, message: "आपका खाता और दस्तावेज़ स्थायी रूप से डिलीट कर दिए गए हैं।" });
}));

// Auto-purge expired documents (DOC_RETENTION_DAYS) and receipts (RECEIPT_RETENTION_DAYS)
async function purgeExpiredDocuments() {
  try {
    const now = Date.now();
    const docCutoff = now - DOC_RETENTION_DAYS * 24 * 60 * 60 * 1000;
    const receiptCutoff = now - RECEIPT_RETENTION_DAYS * 24 * 60 * 60 * 1000;
    const purgedNames = await repo.purgeExpiredDocuments(docCutoff, receiptCutoff);
    for (const sname of purgedNames) {
      secureDeleteFile(path.join(PRIVATE_UPLOADS_DIR, path.basename(sname)));
    }
    if (purgedNames.length > 0) {
      appendAuditLog("DOCUMENT_RETENTION_CLEANUP", "system", "127.0.0.1", { purgedCount: purgedNames.length });
    }
  } catch (_) {}
}
setInterval(purgeExpiredDocuments, 24 * 60 * 60 * 1000).unref();

const DOC_IDOR_MAX_ATTEMPTS = 5;
const DOC_IDOR_LOCKOUT_MS = 15 * 60 * 1000;

app.post("/api/customer/documents/send-otp", requireCustomerAuth, asyncHandler(async (req, res) => {
  const now = Date.now();
  const rawPurpose = String((req.body && req.body.purpose) || "doc").trim().toLowerCase();
  const purpose = rawPurpose === "receipt" ? "receipt" : "doc";
  const otpKey = `docotp:${purpose}:${req.customer.phone}`;
  const existing = await repo.getOtp(otpKey);
  if (existing && existing.lastSentAt && (now - existing.lastSentAt) < 60 * 1000) {
    return res.status(429).json({ success: false, error: "कृपया नया OTP भेजने से पहले 60 सेकंड प्रतीक्षा करें।" });
  }
  const otp = String(crypto.randomInt(100000, 1000000));
  await repo.saveOtp(otpKey, hashToken(otp), now + 2 * 60 * 1000);
  const smsResult = await dispatchSmsOtp(req.customer.phone, otp);
  if (smsResult.configured && !smsResult.sent) {
    await repo.deleteOtp(otpKey);
    return res.status(502).json({ success: false, error: "SMS OTP भेजने में त्रुटि आई।" });
  }
  if (!smsResult.configured) {
    return res.status(503).json({
      success: false,
      smsConfigured: false,
      error: "SMS गेटवे (.env में SMS_API_KEY / SMS_PROVIDER_URL) अभी सेट नहीं है, इसलिए मोबाइल पर SMS नहीं भेजा जा सका।"
    });
  }
  return res.json({ success: true, purpose, expiresInSeconds: 120, message: "6-अंकों का सत्यापन OTP भेजा गया है (2 मिनट वैध)।" });
}));


async function dispatchSmsOtp(phone10, otp) {
  const provider = (process.env.SMS_PROVIDER || "generic").trim().toLowerCase();
  const smsUrl = (process.env.SMS_PROVIDER_URL || "").trim();
  const smsKey = (process.env.SMS_API_KEY || "").trim();
  const templateId = (process.env.SMS_DLT_TEMPLATE_ID || "").trim();
  if (!smsKey || (!smsUrl && provider === "generic")) {
    return { configured: false, sent: false };
  }
  if (provider === "fast2sms") {
    const endpoint = smsUrl || "https://www.fast2sms.com/dev/bulkV2";
    const body = templateId
      ? { route: "dlt", message: templateId, variables_values: otp, numbers: phone10 }
      : { route: "otp", variables_values: otp, numbers: phone10 };
    const r = await fetch(endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json", authorization: smsKey },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(8000)
    });
    return { configured: true, sent: r.ok };
  }
  if (provider === "msg91") {
    const endpoint = smsUrl || "https://control.msg91.com/api/v5/otp";
    const urlObj = new URL(endpoint);
    if (templateId) urlObj.searchParams.set("template_id", templateId);
    urlObj.searchParams.set("mobile", `91${phone10}`);
    urlObj.searchParams.set("otp", otp);
    const r = await fetch(urlObj.toString(), {
      method: "POST",
      headers: { "Content-Type": "application/json", authkey: smsKey },
      signal: AbortSignal.timeout(8000)
    });
    return { configured: true, sent: r.ok };
  }
  const r = await fetch(smsUrl, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${smsKey}` },
    body: JSON.stringify({ phone: phone10, otp }),
    signal: AbortSignal.timeout(8000)
  });
  return { configured: true, sent: r.ok };
}

async function handleDocumentDownload(req, res, requireCustomerReauth) {
  const hdr = req.headers.authorization || "";
  const cookies = parseCookies(req);
  const admTok = hdr.replace(/^Bearer\s+/i, "").trim() || cookies.suraj_adm_sid || "";
  const custTok = hdr.replace(/^Bearer\s+/i, "").trim() || cookies.suraj_cust_sid || "";
  const admSess = admTok ? await repo.getSession(hashToken(admTok)) : null;
  const cust = custTok ? await verifyCustomerToken(custTok, req) : null;
  const forceCustomerMode = Boolean(
    requireCustomerReauth &&
    (cust || String(req.headers["x-portal-context"] || "").toLowerCase() === "customer")
  );
  const isAdmin = Boolean(
    !forceCustomerMode &&
    admSess &&
    admSess.subjectType === "admin" &&
    Date.now() <= admSess.expiresAt &&
    (!admSess.userAgentHash || admSess.userAgentHash === getUserAgentHash(req))
  );
  if (!isAdmin && !cust) {
    return res.status(401).json({ success: false, error: "Unauthorized" });
  }
  if (!isAdmin && cust) {
    const lockCheck = await repo.getLockout("doc_idor", cust.id);
    if (lockCheck && lockCheck.lockedUntil && Date.now() < lockCheck.lockedUntil) {
      return res.status(429).json({
        success: false,
        error: "दूसरे ग्राहक के दस्तावेज़ एक्सेस करने के 5 गलत प्रयासों के कारण आपका खाता 15 मिनट के लिए लॉक है।"
      });
    }
  }
  const dlKey = cust ? `cust:${cust.id}` : `adm:${admSess.role}`;
  const dlRl = await repo.consumeRateLimit(`doc_dl:${dlKey}`, 60 * 1000, 6);
  if (!dlRl.allowed) {
    return res.status(429).json({ success: false, error: "डाउनलोड सीमा (6 डाउनलोड/मिनट) पूरी हो गई है। कृपया 1 मिनट बाद प्रयास करें।" });
  }
  const doc = await repo.findDocumentById(req.params.id);
  if (!doc) return res.status(404).json({ success: false, error: "Document not found" });
  const isPrivateCustomerDoc = !doc.direction || doc.direction === "customer_to_admin";
  const isReceiptDoc = doc.direction === "admin_to_customer" || doc.docType === "receipt";
  if (isReceiptDoc) {
    const expMs = doc.expiresAt
      ? new Date(doc.expiresAt).getTime()
      : (new Date(doc.createdAt).getTime() + RECEIPT_RETENTION_DAYS * 24 * 60 * 60 * 1000);
    if (Date.now() >= expMs) {
      await repo.deleteAdminReceipt(doc.id);
      try { secureDeleteFile(safeVaultPath(doc.storedName)); } catch (_) {}
      appendAuditLog("RECEIPT_EXPIRED_CLEANUP", "system", getClientIp(req), { docId: doc.id });
      return res.status(404).json({
        success: false,
        error: "यह रसीद 1 महीने (30 दिन) की अवधि पूरी होने के कारण सर्वर से स्वतः डिलीट हो चुकी है।"
      });
    }
  }
  if (isAdmin && isPrivateCustomerDoc && admSess.role !== "owner") {
    appendAuditLog("STAFF_PRIVATE_DOC_ACCESS_DENIED", admSess.role, getClientIp(req), { docId: doc.id });
    return res.status(403).json({ success: false, error: "Forbidden: Staff को ग्राहक के निजी दस्तावेज़ डाउनलोड करने की अनुमति नहीं है।" });
  }
  const ownsDoc = Boolean(cust && (doc.direction === "admin_to_customer"
    ? (doc.phone === cust.phone && (!doc.customerId || doc.customerId === cust.id))
    : (doc.customerId === cust.id && doc.phone === cust.phone)));
  if (!isAdmin && !ownsDoc) {
    appendAuditLog("DOCUMENT_ACCESS_DENIED", cust ? cust.phone : "unknown", getClientIp(req), { docId: doc.id });
    const rec = await repo.recordLockoutFailure("doc_idor", cust.id, DOC_IDOR_MAX_ATTEMPTS, DOC_IDOR_LOCKOUT_MS);
    if (rec && rec.count >= DOC_IDOR_MAX_ATTEMPTS) {
      appendAuditLog("CUSTOMER_LOCKED_DOC_IDOR", cust.phone, getClientIp(req), { docId: doc.id, minutes: 15 });
      return res.status(429).json({
        success: false,
        error: "5 गलत प्रयास पूरे हुए — आपका खाता 15 मिनट के लिए लॉक कर दिया गया है।"
      });
    }
    return res.status(403).json({ success: false, error: "Forbidden: आप दूसरे ग्राहक का दस्तावेज़ नहीं देख सकते।" });
  }
  if (!isAdmin && requireCustomerReauth) {
    const { password } = req.body || {};
    const isReceipt = doc.direction === "admin_to_customer";
    const pwCheck = await verifyCustomerDocPassword(req, cust, password, isReceipt ? "रसीद डाउनलोड करने" : "दस्तावेज़ डाउनलोड करने");
    if (!pwCheck.ok) {
      return res.status(pwCheck.status).json({ success: false, error: pwCheck.error });
    }
  }
  appendAuditLog("DOCUMENT_DOWNLOADED", isAdmin ? admSess.role : cust.phone, getClientIp(req), { docId: doc.id });
  let encPath;
  try {
    encPath = safeVaultPath(doc.storedName);
  } catch (_) {
    return res.status(400).json({ success: false, error: "Invalid document storage reference" });
  }
  if (!fs.existsSync(encPath)) return res.status(404).json({ success: false, error: "File missing" });
  let plain;
  try {
    plain = decryptBuffer(fs.readFileSync(encPath), doc.ivHex, doc.tagHex);
  } catch (_) {
    return res.status(500).json({ success: false, error: "Document decryption failed" });
  }
  if (isAdmin && isPrivateCustomerDoc) {
    const dlMeta = await repo.recordAdminDocumentDownload(doc.id, DOC_ADMIN_MAX_DOWNLOADS, DOC_ADMIN_DEBOUNCE_MS);
    if (dlMeta && dlMeta.found) {
      res.setHeader("X-Admin-Downloads-Count", String(dlMeta.count));
      res.setHeader("X-Admin-Downloads-Remaining", String(dlMeta.remaining));
      res.setHeader("X-Admin-Download-Deleted", dlMeta.deleted ? "1" : "0");
      if (dlMeta.deleted) {
        secureDeleteFile(encPath);
        appendAuditLog("AUTO_SHRED_5_ADMIN_DOWNLOADS", admSess.role, getClientIp(req), {
          docId: doc.id,
          phone: doc.phone,
          downloadCount: dlMeta.count
        });
      }
    }
  }
  const mime = doc.ext === ".pdf" ? "application/pdf" : (doc.ext === ".png" ? "image/png" : "image/jpeg");
  res.setHeader("Content-Type", mime);
  res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate, private");
  res.setHeader("Pragma", "no-cache");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Content-Disposition", `attachment; filename="${doc.originalName.replace(/"/g, "")}"`);
  res.send(plain);
}

app.get("/api/documents/:id/download", asyncHandler(async (req, res) => {
  await handleDocumentDownload(req, res, false);
}));

app.post("/api/documents/:id/download", asyncHandler(async (req, res) => {
  await handleDocumentDownload(req, res, true);
}));

// ==================== REPORTS, 2FA SETUP, ENCRYPTED BACKUP & VERIFIED RESTORE ====================
app.get("/api/admin/reports", requireAdminAuth, asyncHandler(async (req, res) => {
  const reports = await repo.getReports();
  res.json({ success: true, ...reports });
}));

app.get("/api/admin/2fa/setup", requireAdminAuth, requireOwnerRole, (req, res) => {
  const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let secret = "";
  const rnd = crypto.randomBytes(20);
  for (let i = 0; i < 16; i++) secret += alpha[rnd[i] % 32];
  const otpauthUri = `otpauth://totp/SurajInfotech:Admin?secret=${secret}&issuer=SurajInfotech`;
  res.json({ success: true, secret, otpauthUri, note: "इस secret को .env में ADMIN_TOTP_SECRET= के आगे सेव करें।" });
});

app.post("/api/admin/vault/rotate-key", requireAdminAuth, requireOwnerRole, asyncHandler(async (req, res) => {
  if (!PREV_ENC_KEY) {
    return res.status(400).json({ success: false, error: "Key Rotation के लिए .env में ENCRYPTION_SECRET_PREVIOUS सेट होना आवश्यक है।" });
  }
  const docs = await repo.listAllDocumentsMeta();
  let rotated = 0;
  let failed = 0;
  for (const doc of docs) {
    try {
      const fp = safeVaultPath(doc.storedName);
      if (!fs.existsSync(fp)) continue;
      const encBuf = fs.readFileSync(fp);
      const plain = decryptBuffer(encBuf, doc.ivHex, doc.tagHex);
      const { encrypted, ivHex, tagHex } = encryptBuffer(plain);
      fs.writeFileSync(fp, encrypted, { mode: 0o600 });
      await repo.updateDocumentEncryption(doc.id, { ivHex, tagHex });
      rotated++;
    } catch (_) {
      failed++;
    }
  }
  appendAuditLog("VAULT_KEY_ROTATED", req.admin.role, getClientIp(req), { rotated, failed });
  res.json({ success: true, rotated, failed, message: `${rotated} दस्तावेज़ नई Encryption Key से री-एन्क्रिप्ट हो गए।` });
}));

app.get("/api/admin/backup/encrypted", requireAdminAuth, requireOwnerRole, asyncHandler(async (req, res) => {
  const snap = await buildFullDataSnapshot(true);
  const jsonBuf = Buffer.from(JSON.stringify(snap), "utf8");
  const checksum = crypto.createHash("sha256").update(jsonBuf).digest("hex");
  const { encrypted, ivHex, tagHex } = encryptBuffer(jsonBuf);
  const filename = `suraj-encrypted-backup-${new Date().toISOString().slice(0,10)}.json`;
  const customerCount = Object.values(snap.customersShards || {}).reduce((acc, s) => acc + Object.keys(s || {}).length, 0);
  const vaultFileCount = Object.keys(snap.vaultFiles || {}).length;
  const envelope = {
    format: "SURAJ_ENC_BACKUP_V1",
    checksumSha256: checksum,
    ivHex,
    tagHex,
    vaultFileCount,
    payloadBase64: encrypted.toString("base64")
  };
  await repo.recordBackupMetadata({
    id: `bak_${Date.now()}_${crypto.randomBytes(3).toString("hex")}`,
    filename,
    checksumSha256: checksum,
    customerCount,
    vaultFileCount,
    sizeBytes: jsonBuf.length,
    createdBy: req.admin.role
  }).catch(() => {});
  appendAuditLog("ENCRYPTED_BACKUP_DOWNLOADED", req.admin.role, getClientIp(req), {
    checksum,
    vaultFileCount
  });
  res.setHeader("Content-Disposition", `attachment; filename="${filename}"`);
  res.json(envelope);
}));

app.post("/api/admin/backup/restore", requireAdminAuth, requireOwnerRole, asyncHandler(async (req, res) => {
  let rollbackSnap = null;
  try {
    const env = req.body || {};
    if (env.format !== "SURAJ_ENC_BACKUP_V1" || !env.payloadBase64 || !env.ivHex || !env.tagHex || !env.checksumSha256) {
      return res.status(400).json({ success: false, error: "अमान्य Encrypted Backup फ़ाइल।" });
    }
    const plain = decryptBuffer(Buffer.from(env.payloadBase64, "base64"), env.ivHex, env.tagHex);
    const actualSum = crypto.createHash("sha256").update(plain).digest("hex");
    if (actualSum !== env.checksumSha256) {
      return res.status(400).json({ success: false, error: "Backup Checksum मेल नहीं खाया — फ़ाइल बदली गई या खराब है।" });
    }
    const snap = JSON.parse(plain.toString("utf8"));
    if (!snap || typeof snap !== "object") {
      return res.status(400).json({ success: false, error: "अमान्य Backup संरचना।" });
    }
    rollbackSnap = await buildFullDataSnapshot(true);
    await repo.restoreFullDataSnapshot(snap);
    shardCache.clear();
    appendAuditLog("ENCRYPTED_BACKUP_RESTORED", req.admin.role, getClientIp(req), {
      checksum: actualSum,
      vaultFileCount: Object.keys(snap.vaultFiles || {}).length
    });
    res.json({ success: true, message: "Verified Encrypted Backup सफलतापूर्वक Restore हो गया!" });
  } catch (err) {
    if (rollbackSnap) {
      try {
        await repo.restoreFullDataSnapshot(rollbackSnap);
        shardCache.clear();
      } catch (_) {}
    }
    if (db.isDbUnavailableError(err)) throw err;
    return res.status(400).json({ success: false, error: "Backup डिक्रिप्ट या Restore नहीं हो सका (गलत कुंजी या खराब फ़ाइल)।" });
  }
}));

app.delete("/api/admin/audit-logs", requireAdminAuth, requireOwnerRole, asyncHandler(async (req, res) => {
  await repo.clearAuditLogs();
  appendAuditLog("AUDIT_LOG_CLEARED", req.admin.role, getClientIp(req));
  res.json({ success: true, message: "Audit Log सफलतापूर्वक साफ़ कर दिया गया।" });
}));

app.get("/api/admin/audit-logs", requireAdminAuth, requireOwnerRole, asyncHandler(async (req, res) => {
  const logs = await repo.listAuditLogs(200);
  res.json({ success: true, data: logs });
}));

app.post("/api/admin/customer/reset-password", requireAdminAuth, requireOwnerRole, asyncHandler(async (req, res) => {
  const cleanPhone = String((req.body && req.body.phone) || "").replace(/\D/g, "").slice(-10);
  if (!/^[6-9]\d{9}$/.test(cleanPhone)) {
    return res.status(400).json({ success: false, error: "कृपया सही 10-अंकों का मोबाइल नंबर डालें।" });
  }
  const cust = await repo.findCustomerByPhone(cleanPhone);
  if (!cust) {
    return res.status(404).json({ success: false, error: "इस मोबाइल नंबर से कोई ग्राहक खाता नहीं मिला।" });
  }
  const randPart = crypto.randomBytes(6).toString("base64url");
  const tempPassword = `Srj@${randPart}9`;
  await repo.updateCustomerPassword(cleanPhone, {
    passwordHash: await hashPasswordAsync(tempPassword),
    activeSessionId: "",
    isReset: true,
    mustChangePassword: true
  });
  await repo.deleteSessionsBySubject("customer", cust.id);

  const oldKey = activePhoneTokenMap.get(cleanPhone);
  if (oldKey) {
    customerSessions.delete(oldKey);
    activePhoneTokenMap.delete(cleanPhone);
  }
  appendAuditLog("CUSTOMER_TEMP_PASSWORD_RESET", req.admin.role, getClientIp(req), { phone: cleanPhone });
  res.json({
    success: true,
    phone: cleanPhone,
    tempPassword,
    message: "अस्थायी पासवर्ड बन गया है। पहचान सत्यापित करके ग्राहक को दें और लॉगिन के बाद बदलने को कहें।"
  });
}));

app.post("/api/admin/change-password", requireAdminAuth, requireOwnerRole, asyncHandler(async (req, res) => {
  const { currentPassword, newPassword, totpCode } = req.body || {};
  if (!(await verifyAdminPasswordAsync(currentPassword))) {
    appendAuditLog("ADMIN_PASSWORD_CHANGE_FAILED", req.admin.role, getClientIp(req));
    return res.status(401).json({ success: false, error: "वर्तमान Admin पासवर्ड गलत है।" });
  }
  const totpSecret = (process.env.ADMIN_TOTP_SECRET || "").trim();
  if (IS_PROD && totpSecret && !verifyTotp(totpSecret, totpCode, "owner_pw_change")) {
    return res.status(401).json({ success: false, error: "मान्य 2FA TOTP कोड आवश्यक है।" });
  }
  if (!isStrongAdminPassword(newPassword)) {
    return res.status(400).json({
      success: false,
      error: "नया पासवर्ड कम से कम 8 अक्षर का हो (बड़ा अक्षर, छोटा अक्षर, नंबर/चिह्न अनिवार्य)।"
    });
  }
  const newHashLine = await hashPasswordAsync(String(newPassword));
  ADMIN_HASH_STORED = newHashLine;
  ADMIN_HASH = null;
  delete process.env.ADMIN_PASSWORD;
  try {
    const envPath = path.join(__dirname, ".env");
    if (fs.existsSync(envPath)) {
      let envTxt = fs.readFileSync(envPath, "utf8");
      envTxt = envTxt.replace(/^ADMIN_PASSWORD=.*\r?\n?/gm, "");
      if (/^ADMIN_PASSWORD_HASH=/m.test(envTxt)) {
        envTxt = envTxt.replace(/^ADMIN_PASSWORD_HASH=.*$/m, `ADMIN_PASSWORD_HASH=${newHashLine}`);
      } else {
        envTxt += `\nADMIN_PASSWORD_HASH=${newHashLine}\n`;
      }
      fs.writeFileSync(envPath, envTxt, "utf8");
    }
  } catch (_) {}
  // Rotate all admin sessions on password change
  adminSessions.clear();
  await repo.deleteSessionsBySubject("admin", "owner");
  const rotatedToken = await issueAdminSession(req.admin.role, req);
  setSessionCookie(res, "suraj_adm_sid", rotatedToken);
  appendAuditLog("ADMIN_PASSWORD_CHANGED", req.admin.role, getClientIp(req));
  res.json({ success: true, token: rotatedToken, message: "Admin पासवर्ड सफलतापूर्वक बदल दिया गया है!" });
}));

function escHtmlSrv(s) {
  return String(s || "").replace(/[&<>"']/g, (m) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[m]));
}

app.get("/api/admin/backup/download", requireAdminAuth, requireOwnerRole, asyncHandler(async (req, res) => {
  const snap = await buildFullDataSnapshot();
  const stamp = new Date().toISOString().slice(0, 10);
  const customers = [];
  for (const shard of Object.values(snap.customersShards || {})) {
    for (const c of Object.values(shard || {})) {
      if (c && c.phone) customers.push(c);
    }
  }
  const inquiries = snap.inquiries || [];
  const complaints = snap.complaints || [];
  const docs = snap.documentsMeta || [];

  const custRows = customers.map((c, idx) => `<tr><td>${idx + 1}</td><td>${escHtmlSrv(c.name)}</td><td>${escHtmlSrv(c.phone)}</td><td>${escHtmlSrv(new Date(c.createdAt).toLocaleString("en-IN"))}</td></tr>`).join("") || '<tr><td colspan="4">कोई ग्राहक नहीं</td></tr>';
  const inqRows = inquiries.map((i, idx) => `<tr><td>${idx + 1}</td><td>${escHtmlSrv(i.name)}</td><td>${escHtmlSrv(i.phone)}</td><td>${escHtmlSrv(i.service)}</td><td>${escHtmlSrv(i.status)}</td><td>${escHtmlSrv(new Date(i.createdAt).toLocaleString("en-IN"))}</td></tr>`).join("") || '<tr><td colspan="6">कोई Inquiry नहीं</td></tr>';
  const cmpRows = complaints.map((cm, idx) => `<tr><td>${idx + 1}</td><td>${escHtmlSrv(cm.name)}</td><td>${escHtmlSrv(cm.phone)}</td><td>${escHtmlSrv(cm.subject)}</td><td>${escHtmlSrv(cm.status)}</td></tr>`).join("") || '<tr><td colspan="5">कोई शिकायत नहीं</td></tr>';

  const htmlReport = `<!DOCTYPE html><html lang="hi"><head><meta charset="UTF-8"><title>Suraj Infotech Backup Report (${stamp})</title>
  <style>body{font-family:Arial,sans-serif;padding:24px;background:#f8fafc;color:#0f172a;}h1,h2{color:#071a4b;}table{width:100%;border-collapse:collapse;background:#fff;margin-bottom:24px;box-shadow:0 2px 8px rgba(0,0,0,0.06);}th{background:#071a4b;color:#facc15;padding:10px;text-align:left;}td{padding:8px 10px;border-bottom:1px solid #e2e8f0;font-size:14px;}</style>
  </head><body>
  <h1>Suraj Infotech — Readable Backup Report (${stamp})</h1>
  <p><strong>कुल ग्राहक:</strong> ${customers.length} | <strong>कुल Inquiries:</strong> ${inquiries.length} | <strong>कुल शिकायतें:</strong> ${complaints.length} | <strong>कुल दस्तावेज़:</strong> ${docs.length}</p>
  <h2>1. पंजीकृत ग्राहक (Customers)</h2>
  <table><thead><tr><th>#</th><th>नाम</th><th>मोबाइल नंबर</th><th>रजिस्ट्रेशन समय</th></tr></thead><tbody>${custRows}</tbody></table>
  <h2>2. ग्राहक Inquiries</h2>
  <table><thead><tr><th>#</th><th>नाम</th><th>मोबाइल</th><th>सेवा</th><th>स्थिति</th><th>समय</th></tr></thead><tbody>${inqRows}</tbody></table>
  <h2>3. शिकायतें (Complaints)</h2>
  <table><thead><tr><th>#</th><th>नाम</th><th>मोबाइल</th><th>विषय</th><th>स्थिति</th></tr></thead><tbody>${cmpRows}</tbody></table>
  </body></html>`;

  appendAuditLog("BACKUP_DOWNLOADED", req.admin.role, getClientIp(req));
  res.setHeader("Content-Disposition", `attachment; filename="suraj-infotech-report-${stamp}.html"`);
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  res.send(htmlReport);
}));

app.post("/api/admin/backup", requireAdminAuth, requireOwnerRole, asyncHandler(async (req, res) => {
  const dest = await runDailyBackup();
  if (!dest) return res.status(500).json({ success: false, error: "Backup failed" });
  appendAuditLog("MANUAL_BACKUP", req.admin.role, getClientIp(req), { file: path.basename(dest) });
  res.json({ success: true, file: path.basename(dest) });
}));

setInterval(runDailyBackup, 24 * 60 * 60 * 1000).unref();

app.use("/api", (req, res) => {
  res.status(404).json({ success: false, error: "API endpoint not found" });
});

app.use((req, res) => {
  const p404 = path.join(PUBLIC_DIR, "404.html");
  if (fs.existsSync(p404)) return res.status(404).sendFile(p404);
  res.status(404).send("Page Not Found");
});

app.use((err, req, res, next) => {
  if (err && err.message === "Not allowed by CORS") {
    return res.status(403).json({ success: false, error: "CORS policy blocked this origin" });
  }
  if (err && err.type === "entity.parse.failed") {
    return res.status(400).json({ success: false, error: "Invalid JSON payload" });
  }
  if (db.isDbUnavailableError(err)) {
    return res.status(503).json({ success: false, error: "डेटाबेस सेवा अभी उपलब्ध नहीं है। कृपया कुछ देर बाद प्रयास करें।" });
  }
  if (err && err.code === "23505") {
    return res.status(409).json({ success: false, error: "यह रिकॉर्ड पहले से मौजूद है।" });
  }
  return res.status(500).json({ success: false, error: "Internal server error" });
});

setInterval(() => {
  const now = Date.now();
  for (const [k, v] of adminSessions.entries()) { if (now > v.expiresAt) adminSessions.delete(k); }
  for (const [k, v] of customerSessions.entries()) { if (now > v.expiresAt) customerSessions.delete(k); }
  for (const [k, v] of captchaStore.entries()) { if (now > v.expiresAt) captchaStore.delete(k); }
  for (const [ip, hits] of apiRateMap.entries()) {
    const fresh = hits.filter((t) => now - t < 60000);
    if (fresh.length) apiRateMap.set(ip, fresh); else apiRateMap.delete(ip);
  }
}, 2 * 60 * 1000).unref();

async function startServer() {
  if (IS_PROD || db.isPgConfigured()) {
    try {
      await db.ensurePgReady();
      console.log("[DB] PostgreSQL connected & schema verified.");
    } catch (err) {
      console.error("[DB FATAL] PostgreSQL connection/schema failed:", err.message);
      process.exit(1);
    }
  } else {
    console.log("[DB DEV] Running in local development JSON mode (DATABASE_URL not set).");
  }
  purgeExpiredDocuments();
  return app.listen(PORT, () => {
    console.log(`Suraj Infotech Server running at http://localhost:${PORT}`);
    console.log(`Customer Portal: http://localhost:${PORT}/customer.html`);
    console.log(`Secret Admin Portal: http://localhost:${PORT}${SECRET_ADMIN_PATH}`);
  });
}

if (require.main === module) {
  startServer();
}

module.exports = app;
