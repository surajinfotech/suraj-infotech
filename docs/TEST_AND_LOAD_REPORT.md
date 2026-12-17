# Suraj Infotech — Automated Test & Load Benchmark Report

> **Important Environment Disclosure**: All tests below were executed in an **offline Linux sandbox** (`x86_64`, 2 vCPU, 7.9 GB RAM, Node.js `v18.20.4`, npm `9.2.0`) without `node_modules` (`express`, `pg`, `argon2`, `cors`), without a running PostgreSQL daemon, without a live ClamAV daemon, and without outbound internet access. **Mock/Shim tests are explicitly separated from real staging tests**, and the site is **NOT LIVE READY** until real Express + PostgreSQL + ClamAV + `npm audit` + multi-browser & staging load tests are executed on the target production host.

## 1. Automated Test Suites (`npm test` — **53 / 53 PASSED** under Mock/Shim)
1. **`tests/run-all-tests.js` (31 / 31 PASSED — Node HTTP Express Shim, Dev JSON Store)**:
   - Syntax check across all 11 JS files (`npm run lint:syntax`)
   - `/api/health`, `/api/csrf-token`, `/api/captcha`, Indian phone validation, DPDP consent, duplicate customer `409`
   - Customer login (`HttpOnly` cookie), profile, 12-field inquiry, document magic-byte check + AES-256-GCM upload/download, cross-customer `403`
   - Admin Owner login, inquiry `orderStatus` update, O(1) customer search, encrypted receipt upload/download, complaint resolution
   - Encrypted vault backup, SHA-256 tamper rejection, rollback-safe restore, Staff RBAC (`403` on Owner endpoints)
   - XSS tag stripping, security headers (`CSP`/`XFO`/`nosniff`), `/.env` honeypot (`404`), CSRF origin block (`403`), password-change session rotation, DPDP export & erasure, and Admin editable rate list (`GET/POST/PATCH/DELETE`).
2. **`tests/test-pg-repo.js` (7 / 7 PASSED — Mock `pg` Pool)**:
   - `NODE_ENV=production` fail-closed check when `DATABASE_URL` is missing, `isDbUnavailableError`, duplicate phone prevention, `ROLLBACK` on error, `dedupe_key` duplicate order prevention, PG snapshot/restore, idempotent JSON-to-PG migration.
3. **`tests/test-auth-security.js` (8 / 8 PASSED — Node HTTP Shim + `scrypt` fallback)**:
   - Password hashing (`Argon2id` when installed / `scrypt N=16384` fallback), mandatory TOTP 2FA + replay protection, Staff `403` on 12 Owner-only APIs, UA-mismatch hijack protection, session rotation, SMS OTP resend cooldown + 3-attempt limit + zero OTP leak, durable lockout (`429`), production cookie flags (`Secure; HttpOnly; SameSite=Strict`).
4. **`tests/test-vault-security.js` (7 / 7 PASSED — Node HTTP Shim + Mock `clamscan`)**:
   - `/api/health` ClamAV mode reporting, extension/magic-byte + quarantine mock-ClamAV rejection, AES-256-GCM encrypted storage, Staff `403` on private customer docs, direct URL & path traversal `404` blocks, HKDF key rotation + backup/restore round-trip, DPDP account erasure file shredding.

## 2. Local Concurrency Benchmark (`node tests/load-benchmark.js` — Node HTTP Shim)
Measured on `GET /api/health` (single-IP burst against built-in 200 req/min rate limiter):

| Concurrency Tier | Total Time (ms) | Throughput (RPS) | 200 OK | 429 Rate-Limited | 5xx / Net Errors | p50 (ms) | p95 (ms) | p99 (ms) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **100 concurrent** | 68.41 | 1,461.7 | 100 | 0 | 0 | 57.92 | 58.66 | 61.47 |
| **500 concurrent** | 164.44 | 3,040.5 | 200 | 300 | 0 | 149.01 | 151.04 | 151.41 |
| **1,000 concurrent** | 1,185.24 | 843.7 | 0 | 1,000 | 0 | 164.13 | 1,157.83 | 1,159.54 |

- **100,000-Record Sharded O(1) Lookup**: 1,000 lookups across 100,000 synthetic records completed in **0.700 ms** (**0.700 µs** avg).

## 3. Not Tested in Offline Sandbox (Production Blockers)
- Real Express + Real PostgreSQL (`DATABASE_URL`) integration & DB Read/Write/Login load tests
- `package-lock.json` generation & `npm audit` dependency vulnerability scan
- Live ClamAV (`clamd`/`clamscan`), live SMS OTP (`SMS_PROVIDER_URL`), and live Telegram bot (`TELEGRAM_BOT_TOKEN`)
- Real multi-browser & mobile device rendering/touch QA
- **Cash/Bank/Wallet Ledger** and **Monthly Profit and Loss** (not implemented in this codebase)
