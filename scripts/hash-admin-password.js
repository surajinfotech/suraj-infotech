#!/usr/bin/env node
// Usage: node scripts/hash-admin-password.js "YourStrongPassword"
const { hashPasswordAsync, isArgon2Available } = require("../auth-crypto");

const pw = process.argv[2];
if (!pw || pw.length < 8) {
  console.error("Usage: node scripts/hash-admin-password.js \"<min-8-char-strong-password>\"");
  process.exit(1);
}

hashPasswordAsync(pw).then((hash) => {
  console.log(`Algorithm: ${isArgon2Available() ? "Argon2id" : "scrypt (N=16384, r=8, p=1)"}`);
  console.log("Add this line to your .env file (and remove plaintext ADMIN_PASSWORD):");
  console.log(`ADMIN_PASSWORD_HASH=${hash}`);
});
