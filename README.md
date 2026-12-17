# Suraj Infotech — Complete Production Website

Official digital services, CSC, accessories, hardware repair, and wedding card portal for **Suraj Infotech** (Ashapura Lakh Road, Bikram Banglapar, Bikram, Patna, Bihar).

## Key Features
- **Preserved Brand & Design**: Original `index.html`, logo, hero photo, color palette, and responsive Hindi/English layout.
- **Round-Shaped Customer Product Search & Enquiry Form (`services.html`)**: Live search across 4 product/service catalogs (`SI-CSC-*`, `SI-ACC-*`, `SI-REP-*`, `SI-WED-*`), 12 structured fields, math CAPTCHA, DPDP consent, direct Admin Dashboard persistence, and optional Telegram Bot notification.
- **Customer Portal (`customer.html`)**: `HttpOnly` cookie sessions, 5-minute OTP forgot/reset with countdown, live Order Lifecycle tracking (`New Enquiry` → `Confirmed Order` → `Processing` → `Ready` → `Delivered`), AES-256-GCM encrypted document upload, Customer Receipt Download, Complaints, and DPDP data export/erasure.
- **Admin Dashboard (`suraj-portal-9x7k.html`)**: Single-active-panel toggle bar, Inquiry & `orderStatus` management, Customer Search (`GET /api/admin/customers`), Encrypted Document Download, Customer Receipt Upload, Complaints management, Audit Logs, and Rollback-Safe Encrypted Vault Backups (`SURAJ_ENC_BACKUP_V1`).
- **PostgreSQL + Sharded JSON Fallback**: Full `schema.sql` + `migrations/*.sql` + `scripts/migrate-json-to-pg.js`.

## Quick Start
```bash
npm install
cp .env.example .env
# Edit .env with strong ADMIN_PASSWORD (dev) or ADMIN_PASSWORD_HASH + ENCRYPTION_SECRET + ADMIN_TOTP_SECRET (prod)
npm start
```

## Testing & Benchmarking
```bash
npm run lint:syntax
npm test
npm run benchmark
```

## Documentation
- `docs/SECURITY_AUDIT_REPORT.md`
- `docs/API_DOCUMENTATION.md`
- `docs/BACKUP_AND_RECOVERY_GUIDE.md`
- `docs/TEST_AND_LOAD_REPORT.md`
- `DEPLOYMENT.md`
