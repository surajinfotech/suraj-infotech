// Parameterized PostgreSQL Adapter (Required in Production)
const fs = require("fs");
const path = require("path");

let pool = null;

function isPgConfigured() {
  return Boolean((process.env.DATABASE_URL || "").trim());
}

function buildSslConfig() {
  if (process.env.PG_SSL === "0") return false;
  const caPath = (process.env.PG_SSL_CA_PATH || "").trim();
  if (caPath && fs.existsSync(caPath)) {
    return {
      rejectUnauthorized: true,
      ca: fs.readFileSync(caPath, "utf8")
    };
  }
  return {
    rejectUnauthorized: process.env.PG_SSL_REJECT_UNAUTHORIZED !== "0"
  };
}

function getPool() {
  if (!isPgConfigured()) return null;
  if (!pool) {
    const { Pool } = require("pg");
    pool = new Pool({
      connectionString: process.env.DATABASE_URL,
      ssl: buildSslConfig(),
      max: Math.min(100, Math.max(2, parseInt(process.env.PG_POOL_MAX, 10) || 25)),
      min: Math.max(0, parseInt(process.env.PG_POOL_MIN, 10) || 2),
      idleTimeoutMillis: parseInt(process.env.PG_IDLE_TIMEOUT_MS, 10) || 30000,
      connectionTimeoutMillis: parseInt(process.env.PG_CONN_TIMEOUT_MS, 10) || 5000,
      statement_timeout: parseInt(process.env.PG_STATEMENT_TIMEOUT_MS, 10) || 15000,
      query_timeout: parseInt(process.env.PG_QUERY_TIMEOUT_MS, 10) || 15000
    });
    pool.on("error", (err) => {
      console.error("[PG POOL ERROR]", err.message);
    });
  }
  return pool;
}

async function query(sql, params = []) {
  const p = getPool();
  if (!p) throw new Error("PostgreSQL DATABASE_URL not configured");
  return p.query(sql, params);
}

async function withTransaction(fn) {
  const p = getPool();
  if (!p) throw new Error("PostgreSQL DATABASE_URL not configured");
  const client = await p.connect();
  try {
    await client.query("BEGIN");
    const res = await fn(client);
    await client.query("COMMIT");
    return res;
  } catch (err) {
    try { await client.query("ROLLBACK"); } catch (_) {}
    throw err;
  } finally {
    client.release();
  }
}

async function initPgSchema() {
  const p = getPool();
  if (!p) return false;
  const schemaPath = path.join(__dirname, "schema.sql");
  if (fs.existsSync(schemaPath)) {
    const sql = fs.readFileSync(schemaPath, "utf8");
    await p.query(sql);
  }
  return true;
}

async function ensurePgReady() {
  const p = getPool();
  if (!p) throw new Error("DATABASE_URL is not configured");
  await p.query("SELECT 1");
  await initPgSchema();
  return true;
}

async function checkPgHealth() {
  const p = getPool();
  if (!p) return { connected: false, mode: "json-dev-only" };
  try {
    await p.query("SELECT 1");
    return { connected: true, mode: "postgresql" };
  } catch (err) {
    return { connected: false, mode: "postgresql-error", error: err.message };
  }
}

function isDbUnavailableError(err) {
  if (!err) return false;
  const code = String(err.code || "");
  const msg = String(err.message || "");
  return (
    ["ECONNREFUSED", "ENOTFOUND", "ETIMEDOUT", "ECONNRESET", "57P01", "57P02", "57P03", "08000", "08003", "08006"].includes(code) ||
    msg.includes("Connection terminated") ||
    msg.includes("timeout exceeded")
  );
}

async function closePool() {
  if (pool) {
    const p = pool;
    pool = null;
    await p.end().catch(() => {});
  }
}

module.exports = {
  isPgConfigured,
  getPool,
  query,
  withTransaction,
  initPgSchema,
  ensurePgReady,
  checkPgHealth,
  isDbUnavailableError,
  closePool
};
