# Suraj Infotech — REST API Documentation

Base URL: `http://localhost:3000` (or production HTTPS domain)

## Public & Security Utility Endpoints
- `GET /api/health` — Returns `{ status: "ok", shop: "Suraj Infotech", time, database: { connected, mode } }`.
- `GET /api/csrf-token` — Issues `suraj_csrf` cookie and returns `{ csrfToken }`.
- `GET /api/captcha` — Issues one-time math challenge `{ id, question }`.

## Customer Authentication & Account (`/api/customer/*`)
- `POST /api/customer/register` — Registers customer (`name`, `phone`, `password`, `captchaId`, `captchaAnswer`, `consent: true`). Enforces genuine 10-digit Indian mobile (`6–9`).
- `POST /api/customer/login` — Authenticates customer, sets `HttpOnly; SameSite=Lax` cookie `suraj_cust_sid`, returns `{ success, token, customer }`.
- `POST /api/customer/logout` — Revokes session and clears `suraj_cust_sid`.
- `POST /api/customer/forgot-otp` — Generates 5-minute OTP (`otpStore`, optionally dispatched via `SMS_PROVIDER_URL`).
- `POST /api/customer/reset-password` — Verifies OTP and resets password.
- `GET /api/customer/profile` *(Customer Auth)* — Returns authenticated customer profile.
- `POST /api/customer/change-password` *(Customer Auth)* — Changes customer password.
- `GET /api/customer/export-data` *(Customer Auth)* — DPDP Act 2023 JSON export (`profile`, `inquiries`, `complaints`, `documents`).
- `DELETE /api/customer/account` *(Customer Auth)* — Permanently deletes customer, inquiries, and securely wipes encrypted vault files.

## Inquiries, Products & Order Lifecycle
- `POST /api/inquiries` *(Customer Auth)* — Creates structured 12-field Product Enquiry (`name`, `phone`, `altPhone`, `productCategory`, `productName`, `productId`, `productImage`, `quantity`, `expectedPrice`, `address`, `enquiryDate`, `message`, `captchaId`, `captchaAnswer`, `consent: true`) with `orderStatus: "New Enquiry"`. Triggers Telegram Bot notification if configured.
- `GET /api/customer/inquiries` *(Customer Auth)* — Lists authenticated customer's inquiries and live `orderStatus`.
- `GET /api/inquiries` *(Admin Auth)* — Lists all customer inquiries.
- `PATCH /api/inquiries/:id` *(Admin Auth)* — Updates `status` (`Pending` | `Completed`) and/or `orderStatus` (`New Enquiry`, `Confirmed Order`, `Processing`, `Ready`, `Delivered`, `Cancelled`).
- `DELETE /api/inquiries/:id` *(Admin Owner)* — Deletes an inquiry.

## Encrypted Documents & Customer Receipts (`/api/customer/documents`, `/api/admin/receipts`, `/api/documents/:id/download`)
- `POST /api/customer/documents` *(Customer Auth)* — Uploads PDF/JPG/PNG (<= 2 MB, magic-byte verified), encrypts with AES-256-GCM into `private_uploads/`.
- `GET /api/customer/documents` *(Customer Auth)* — Lists customer's uploaded documents.
- `DELETE /api/customer/documents/:id` *(Customer Auth)* — Securely deletes customer's document.
- `GET /api/customer/receipts` *(Customer Auth)* — Lists receipts/slips sent by Admin to the customer.
- `POST /api/admin/receipts` *(Admin Auth)* — Uploads AES-256-GCM encrypted receipt/slip for a customer (`phone`, `title`, `filename`, `base64Data`).
- `GET /api/admin/receipts` *(Admin Auth)* — Lists all sent receipts.
- `DELETE /api/admin/receipts/:id` *(Admin Owner)* — Deletes a receipt.
- `GET /api/documents/:id/download` *(Owner Customer or Admin Auth)* — Decrypts and streams document/receipt; blocks other customers with `403`.

## Complaints & Admin Management
- `POST /api/customer/complaints` *(Customer Auth)* & `GET /api/customer/complaints` *(Customer Auth)*
- `GET /api/admin/complaints` *(Admin Auth)* & `PATCH /api/admin/complaints/:id` *(Admin Auth)*
- `GET /api/admin/customers?q=...&page=1&limit=50` *(Admin Auth)* — Paginated + O(1) phone customer search.
- `GET /api/admin/documents` *(Admin Auth)* — Lists customer uploaded documents.
- `GET /api/admin/reports` *(Admin Auth)* — Daily/monthly inquiry & complaint summary.
- `GET /api/admin/audit-logs` *(Admin Auth)* & `DELETE /api/admin/audit-logs` *(Admin Owner)*
- `GET /api/admin/backup/encrypted` *(Admin Owner)* — Downloads AES-256-GCM encrypted JSON backup including `vaultFiles` + SHA-256 checksum.
- `POST /api/admin/backup/restore` *(Admin Owner)* — Verifies AES-256-GCM + SHA-256 checksum and restores atomically with pre-restore rollback on error.
- `GET /api/admin/backup/download` *(Admin Owner)* — Downloads readable HTML backup report.
- `POST /api/admin/backup` *(Admin Owner)* — Triggers manual daily backup snapshot.
