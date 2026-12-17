# Suraj Infotech — Backup, Vault & Disaster Recovery Guide

## 1. Automated & Manual Backups
- **Daily Automatic Snapshot**: `runDailyBackup()` writes `data/backups/backup-YYYY-MM-DD.json` every 24 hours (retaining the latest 7 snapshots).
- **Encrypted Full Vault Backup (`SURAJ_ENC_BACKUP_V1`)**:
  - Endpoint: `GET /api/admin/backup/encrypted` (Owner role only).
  - Contents: All sharded customer records (`customersShards`), `inquiries`, `complaints`, `documentsMeta`, `auditLogs`, `lockStates`, and all AES-256-GCM encrypted `.enc` files from `private_uploads/` (`vaultFiles`).
  - Integrity: Encrypted with `ENCRYPTION_SECRET` (AES-256-GCM) and protected by a SHA-256 checksum (`checksumSha256`).
- **Readable HTML Report**: `GET /api/admin/backup/download` (Owner role only) exports an HTML report of customers, inquiries, and complaints.

## 2. Rollback-Safe Restore Procedure
1. Log in to `/suraj-portal-9x7k.html` as **Owner**.
2. Click **♻️ Restore Backup** and select the downloaded `suraj-encrypted-backup-YYYY-MM-DD.json` file (or `POST /api/admin/backup/restore`).
3. The server decrypts the envelope, verifies `SHA-256` against `checksumSha256`, takes an in-memory pre-restore rollback snapshot, atomically restores all JSON shards and `.enc` vault files (`0o600`), and rolls back automatically if any write fails.

## 3. PostgreSQL Backup & Migration
- **Schema Setup**: Run `psql "$DATABASE_URL" -f schema.sql` (or apply `migrations/001_initial_schema.sql` and `migrations/002_orders_receipts_backups.sql`).
- **JSON → PostgreSQL Migration**: Run `npm run migrate` (`node scripts/migrate-json-to-pg.js`). It runs inside a single SQL transaction (`BEGIN`/`COMMIT`/`ROLLBACK`) and prints counts for `total`, `migrated`, `duplicates`, `missingCustomer`, and `invalid`.
- **PostgreSQL Dump**: Schedule `pg_dump "$DATABASE_URL" -Fc -f suraj_pg_$(date +%F).dump` on your production host.

## 4. Document Retention Cleanup
- `DOC_RETENTION_DAYS` (default `365`) automatically purges expired documents via `secureDeleteFile()` (zero-overwrite before `unlink`) and logs `DOCUMENT_RETENTION_CLEANUP` in the audit log.
