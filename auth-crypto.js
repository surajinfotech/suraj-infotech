/**
 * Suraj Infotech — Cryptographic Password Hashing (Argon2id + scrypt)
 * Uses Argon2id when the optional `argon2` package is installed, with high-cost
 * Node crypto.scrypt (N=16384, r=8, p=1) fallback, and verifies legacy formats.
 */
const crypto = require("crypto");
const util = require("util");

const scryptAsync = util.promisify(crypto.scrypt);

let argon2 = null;
try {
  argon2 = require("argon2");
} catch (_) {
  argon2 = null;
}

const SCRYPT_N = 16384;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const SCRYPT_KEYLEN = 64;

function isArgon2Available() {
  return Boolean(argon2);
}

async function hashPasswordAsync(password) {
  const pw = String(password || "");
  if (argon2) {
    return argon2.hash(pw, {
      type: argon2.argon2id,
      memoryCost: 65536,
      timeCost: 3,
      parallelism: 1
    });
  }
  const salt = crypto.randomBytes(16).toString("hex");
  const derived = await scryptAsync(pw, salt, SCRYPT_KEYLEN, {
    N: SCRYPT_N,
    r: SCRYPT_R,
    p: SCRYPT_P,
    maxmem: 64 * 1024 * 1024
  });
  return `scrypt$${SCRYPT_N}$${SCRYPT_R}$${SCRYPT_P}$${salt}$${derived.toString("hex")}`;
}

async function verifyPasswordAsync(password, stored) {
  try {
    const pw = String(password || "");
    const hashStr = String(stored || "");
    if (!pw || !hashStr) return false;

    if (hashStr.startsWith("$argon2")) {
      if (!argon2) return false;
      return await argon2.verify(hashStr, pw);
    }

    if (hashStr.startsWith("scrypt$")) {
      const parts = hashStr.split("$");
      if (parts.length !== 6) return false;
      const N = Number(parts[1]);
      const r = Number(parts[2]);
      const p = Number(parts[3]);
      const salt = parts[4];
      const hexHash = parts[5];
      if (!N || !r || !p || !salt || !hexHash) return false;
      const hashBuf = Buffer.from(hexHash, "hex");
      const derivedBuf = await scryptAsync(pw, salt, hashBuf.length, {
        N,
        r,
        p,
        maxmem: 64 * 1024 * 1024
      });
      if (hashBuf.length !== derivedBuf.length) return false;
      return crypto.timingSafeEqual(hashBuf, derivedBuf);
    }

    // Legacy <saltHex>:<derivedHex> format
    const [salt, hexHash] = hashStr.split(":");
    if (!salt || !hexHash) return false;
    const hashBuf = Buffer.from(hexHash, "hex");
    const derivedBuf = await scryptAsync(pw, salt, hashBuf.length);
    if (hashBuf.length !== derivedBuf.length) return false;
    return crypto.timingSafeEqual(hashBuf, derivedBuf);
  } catch (_) {
    return false;
  }
}

module.exports = {
  isArgon2Available,
  hashPasswordAsync,
  verifyPasswordAsync
};
