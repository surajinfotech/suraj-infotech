# Suraj Infotech — Security Audit Report (Updated 2026-12-11)

Status: **NOT YET PRODUCTION READY** (code-level hardening applied and verified offline; live PostgreSQL, ClamAV daemon, SMS OTP gateway, `npm audit`, HTTPS reverse proxy, and 100/500/1,000-user load tests require a networked staging/production environment).

## Before vs. After Code Changes Applied
| Area | Before | After |
| --- | --- | --- |
| Daily Backup (`server.js` `runDailyBackup`) | Wrote unencrypted plaintext `backup-YYYY-MM-DD.json` | Encrypts with AES-256-GCM + SHA-256 checksum (`SURAJ_ENC_BACKUP_V1`) to `backup-YYYY-MM-DD.enc.json` with `0o600` permissions and securely deletes legacy plaintext `backup-*.json` files |
| Global `/api/` Rate Limiter (`server.js`) | In-memory `apiRateMap = new Map()` only | Calls `repo.consumeRateLimit("api_global:" + ip, 60000, 300)` (PostgreSQL-backed across instances when `DATABASE_URL` is active, bounded RAM fallback on DB error) |
| Document Download Rate Limit (`server.js`) | No dedicated download limit | Added per-IP `repo.consumeRateLimit("doc_dl:" + ip, 60000, 60)` on `GET /api/documents/:id/download` |
| External Malware API (`server.js`) | `fetch(scanUrl, ...)` had no timeout | Added `signal: AbortSignal.timeout(10000)` and fails closed in production |
| SMS OTP (`server.js`) | `crypto.randomInt(100000, 999999)` without timeout | Updated to `crypto.randomInt(100000, 1000000)` with `signal: AbortSignal.timeout(8000)` |
| CSRF Origin Validation (`server.js`) | Prefix match (`val.startsWith(o)`) | Exact origin match via `new URL(val).origin` inside `Set` |
| Frontend Cookie + CSRF (`public/js/*.js`) | Bearer token headers without automatic CSRF header | Same-origin `/api/` requests include `credentials: "same-origin"` and `X-CSRF-Token` from `suraj_csrf` cookie |
| Dead Duplicate Crypto (`server.js`) | Unused `hashPassword` / `verifyPassword` duplicates | Removed; all password hashing/verification routes through `auth-crypto.js` (`Argon2id` + `scrypt` `N=16384, r=8, p=1`) |
| WhatsApp Links & Tabnabbing (`public/js/script.js`, `public/*.html`) | Click interceptor hijacked logged-out WhatsApp clicks to `#heroCircleCard`; `policies.html` used `tel:` for WhatsApp; missing `noopener noreferrer` | WhatsApp links/buttons open `https://wa.me/917868829867` directly; `policies.html` separates `tel:` and `wa.me`; `rel="noopener noreferrer"` added |
| `.gitignore` | Covered only 4 entries | Excludes `.env`, `.env.*` (`!.env.example`), `data/`, `private_uploads/`, `quarantine_uploads/`, `backups/`, `*.enc.json`, `*.tmp`, `*.bak`, `*.log`, `.DS_Store` |

## Test Execution Results (This Environment)
- `npm run lint:syntax` (11 JS files): **PASS**
- `tests/run-all-tests.js` (32 core & anti-fraud checks on Node HTTP Express shim): **PASS**
- `tests/test-pg-repo.js` (7 PostgreSQL repository & migration checks with mock `pg` Pool): **PASS (Mock)**
- `tests/test-auth-security.js` (8 auth, 2FA, RBAC, lockout, OTP checks): **PASS**
- `tests/test-vault-security.js` (7 upload, magic-byte, key rotation, DPDP erasure checks with mock `clamscan`): **PASS (Mock)**
- `tests/test-browser-e2e.py` (Headless Chrome `file://` mode across 12 HTML pages at `1440x900` & `375x812`): **PASS (`file://` only)**

## Not Executed / Pending Staging & Production Requirements
1. Live PostgreSQL server (`DATABASE_URL` with `PG_SSL=1`, `PG_SSL_REJECT_UNAUTHORIZED=1`, least-privilege DB role) and live rollback verification.
2. Live ClamAV binary (`CLAMSCAN_PATH`) or `MALWARE_SCAN_URL` scanning real quarantine files.
3. Live SMS gateway (`SMS_PROVIDER_URL`, `SMS_API_KEY`) end-to-end OTP delivery to a test handset.
4. Networked `npm audit` and lockfile generation (`package-lock.json`).
5. Live `http://`/`https://` Chrome click-through (blocked by offline container browser policy) and 100 / 500 / 1,000 concurrent user load test against real Express + PostgreSQL.
6. Legal/compliance sign-off: DPDP Act 2023 notice/grievance contact details and UIDAI/CSC authorization verification before advertising restricted services.
