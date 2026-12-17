-- Migration 001: Core Suraj Infotech PostgreSQL Schema (Customers, Staff, Sessions, Inquiries, Complaints, Documents, OTP, Audit Logs)

CREATE TABLE IF NOT EXISTS customers (
  id VARCHAR(64) PRIMARY KEY,
  name VARCHAR(120) NOT NULL,
  phone VARCHAR(10) NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  consent_accepted_at TIMESTAMPTZ NOT NULL,
  password_reset_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_customers_phone ON customers (phone);
CREATE INDEX IF NOT EXISTS idx_customers_created_at ON customers (created_at DESC);

CREATE TABLE IF NOT EXISTS staff_users (
  id VARCHAR(64) PRIMARY KEY,
  username VARCHAR(60) NOT NULL UNIQUE,
  role VARCHAR(20) NOT NULL CHECK (role IN ('owner', 'staff')),
  password_hash TEXT NOT NULL,
  totp_secret VARCHAR(128),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS sessions (
  token_hash CHAR(64) PRIMARY KEY,
  subject_type VARCHAR(20) NOT NULL CHECK (subject_type IN ('customer', 'admin')),
  subject_id VARCHAR(64) NOT NULL,
  role VARCHAR(20) DEFAULT 'customer',
  phone VARCHAR(10),
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions (expires_at);
CREATE INDEX IF NOT EXISTS idx_sessions_phone ON sessions (phone);

CREATE TABLE IF NOT EXISTS inquiries (
  id VARCHAR(64) PRIMARY KEY,
  customer_id VARCHAR(64) NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
  name VARCHAR(120) NOT NULL,
  phone VARCHAR(10) NOT NULL,
  alt_phone VARCHAR(10) DEFAULT '',
  service VARCHAR(120) NOT NULL,
  message TEXT DEFAULT '',
  status VARCHAR(20) NOT NULL DEFAULT 'Pending' CHECK (status IN ('Pending', 'Completed')),
  consent_accepted_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_inquiries_customer_id ON inquiries (customer_id);
CREATE INDEX IF NOT EXISTS idx_inquiries_phone_created ON inquiries (phone, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_inquiries_created_at ON inquiries (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_inquiries_status ON inquiries (status);

CREATE TABLE IF NOT EXISTS complaints (
  id VARCHAR(64) PRIMARY KEY,
  customer_id VARCHAR(64) NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
  phone VARCHAR(10) NOT NULL,
  subject VARCHAR(150) NOT NULL,
  description TEXT NOT NULL,
  status VARCHAR(20) NOT NULL DEFAULT 'Open' CHECK (status IN ('Open', 'In Progress', 'Resolved')),
  admin_note TEXT DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_complaints_customer_id ON complaints (customer_id);
CREATE INDEX IF NOT EXISTS idx_complaints_phone_created ON complaints (phone, created_at DESC);

CREATE TABLE IF NOT EXISTS customer_documents (
  id VARCHAR(64) PRIMARY KEY,
  customer_id VARCHAR(64) NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
  phone VARCHAR(10) NOT NULL,
  original_name VARCHAR(180) NOT NULL,
  stored_name VARCHAR(180) NOT NULL UNIQUE,
  mime_type VARCHAR(80) NOT NULL,
  size_bytes INTEGER NOT NULL,
  iv_hex CHAR(24) NOT NULL,
  auth_tag_hex CHAR(32) NOT NULL,
  sha256_hex CHAR(64) NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_documents_customer_id ON customer_documents (customer_id);

CREATE TABLE IF NOT EXISTS otp_requests (
  phone VARCHAR(10) PRIMARY KEY,
  otp_hash CHAR(64) NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS audit_logs (
  id VARCHAR(64) PRIMARY KEY,
  action VARCHAR(80) NOT NULL,
  actor VARCHAR(80) NOT NULL,
  ip VARCHAR(64) NOT NULL,
  details JSONB DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ON audit_logs (created_at DESC);
