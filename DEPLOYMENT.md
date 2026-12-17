# Suraj Infotech — Production Deployment Guide

## 1. Environment Variables (`.env`)
Copy `.env.example` to `.env` and set:
- `NODE_ENV=production`
- `ADMIN_PASSWORD_HASH`: Generate with `node scripts/hash-admin-password.js "YourStrongPass"`
- `ENCRYPTION_SECRET`: Random 32+ character string (separate from Admin password)
- `ADMIN_TOTP_SECRET`: Base32 secret from Admin 2FA Setup
- `ALLOWED_ORIGIN`: Your HTTPS domain (e.g. `https://surajinfotech.in`)
- `TRUST_PROXY=1` (when behind Nginx / Cloudflare / Reverse Proxy)
- `DATABASE_URL`: PostgreSQL connection string
- Optional: `SMS_PROVIDER_URL`, `SMS_API_KEY`, `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`, `CLAMSCAN_PATH`

## 2. PostgreSQL Database Setup
```bash
psql "$DATABASE_URL" -f schema.sql
# Or run incremental migrations:
# psql "$DATABASE_URL" -f migrations/001_initial_schema.sql
# psql "$DATABASE_URL" -f migrations/002_orders_receipts_backups.sql
npm run migrate
```

## 3. Process Manager & HTTPS
```bash
npm install --production
npm audit --production
pm2 start server.js --name suraj-infotech
pm2 save
```
Place Nginx or Caddy in front of port `3000` with TLS (Let's Encrypt) and `proxy_set_header X-Forwarded-Proto $scheme;`.
