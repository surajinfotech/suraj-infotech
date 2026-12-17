-- Suraj Infotech — Production PostgreSQL Schema (1M+ Customer Scale)

CREATE TABLE IF NOT EXISTS customers (
  id VARCHAR(64) PRIMARY KEY,
  name VARCHAR(120) NOT NULL,
  phone VARCHAR(10) NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  active_session_id VARCHAR(64) DEFAULT '',
  consent_accepted_at TIMESTAMPTZ NOT NULL,
  password_changed_at TIMESTAMPTZ,
  password_reset_at TIMESTAMPTZ,
  must_change_password BOOLEAN NOT NULL DEFAULT FALSE,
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
  user_agent_hash CHAR(64) DEFAULT '',
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions (expires_at);
CREATE INDEX IF NOT EXISTS idx_sessions_phone ON sessions (phone);

CREATE TABLE IF NOT EXISTS products (
  id VARCHAR(64) PRIMARY KEY,
  category VARCHAR(80) NOT NULL,
  name VARCHAR(140) NOT NULL,
  price_hint VARCHAR(60) DEFAULT '',
  stock_status VARCHAR(30) NOT NULL DEFAULT 'In Stock',
  image_path VARCHAR(255) DEFAULT '',
  stored_file VARCHAR(255) DEFAULT '',
  replace_index INTEGER,
  active BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (category, replace_index)
);
CREATE INDEX IF NOT EXISTS idx_products_category ON products (category);

CREATE TABLE IF NOT EXISTS inquiries (
  id VARCHAR(64) PRIMARY KEY,
  customer_id VARCHAR(64) NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
  name VARCHAR(120) NOT NULL,
  phone VARCHAR(10) NOT NULL,
  alt_phone VARCHAR(10) DEFAULT '',
  service VARCHAR(120) NOT NULL,
  product_category VARCHAR(80) DEFAULT '',
  product_name VARCHAR(140) DEFAULT '',
  product_id VARCHAR(40) DEFAULT '',
  product_image TEXT DEFAULT '',
  quantity INTEGER NOT NULL DEFAULT 1 CHECK (quantity >= 1),
  expected_price VARCHAR(60) DEFAULT '',
  address VARCHAR(255) DEFAULT '',
  enquiry_date DATE,
  message TEXT DEFAULT '',
  status VARCHAR(20) NOT NULL DEFAULT 'Pending' CHECK (status IN ('Pending', 'Completed')),
  order_status VARCHAR(30) NOT NULL DEFAULT 'New Enquiry' CHECK (order_status IN ('New Enquiry', 'Confirmed Order', 'Processing', 'Ready', 'Delivered', 'Cancelled')),
  dedupe_key VARCHAR(128) UNIQUE,
  consent_accepted_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_inquiries_customer_id ON inquiries (customer_id);
CREATE INDEX IF NOT EXISTS idx_inquiries_phone_created ON inquiries (phone, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_inquiries_created_at ON inquiries (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_inquiries_status ON inquiries (status);
CREATE INDEX IF NOT EXISTS idx_inquiries_order_status ON inquiries (order_status);

CREATE TABLE IF NOT EXISTS complaints (
  id VARCHAR(64) PRIMARY KEY,
  customer_id VARCHAR(64) NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
  phone VARCHAR(10) NOT NULL,
  name VARCHAR(120) DEFAULT '',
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
  customer_id VARCHAR(64) REFERENCES customers(id) ON DELETE SET NULL,
  phone VARCHAR(10) NOT NULL,
  doc_type VARCHAR(20) NOT NULL DEFAULT 'upload' CHECK (doc_type IN ('upload', 'receipt')),
  direction VARCHAR(30) NOT NULL DEFAULT 'customer_to_admin' CHECK (direction IN ('customer_to_admin', 'admin_to_customer')),
  title VARCHAR(180) DEFAULT '',
  original_name VARCHAR(180) NOT NULL,
  stored_name VARCHAR(180) NOT NULL UNIQUE,
  ext VARCHAR(16) NOT NULL DEFAULT '.pdf',
  mime_type VARCHAR(80) NOT NULL,
  size_bytes INTEGER NOT NULL CHECK (size_bytes > 0),
  iv_hex CHAR(24) NOT NULL,
  auth_tag_hex CHAR(32) NOT NULL,
  sha256_hex CHAR(64) NOT NULL,
  uploaded_by VARCHAR(40) DEFAULT 'customer',
  admin_download_count INTEGER NOT NULL DEFAULT 0,
  last_admin_download_at TIMESTAMPTZ,
  expires_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_documents_customer_id ON customer_documents (customer_id);
CREATE INDEX IF NOT EXISTS idx_documents_phone_type ON customer_documents (phone, doc_type, created_at DESC);

CREATE TABLE IF NOT EXISTS otp_requests (
  phone VARCHAR(10) PRIMARY KEY,
  otp_hash CHAR(64) NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  last_sent_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  resend_count INTEGER NOT NULL DEFAULT 1,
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

CREATE TABLE IF NOT EXISTS backup_metadata (
  id VARCHAR(64) PRIMARY KEY,
  filename VARCHAR(180) NOT NULL,
  checksum_sha256 CHAR(64) NOT NULL,
  customer_count INTEGER NOT NULL DEFAULT 0,
  vault_file_count INTEGER NOT NULL DEFAULT 0,
  size_bytes BIGINT NOT NULL DEFAULT 0,
  created_by VARCHAR(60) NOT NULL DEFAULT 'system',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS auth_lockouts (
  lock_key VARCHAR(128) PRIMARY KEY,
  scope VARCHAR(32) NOT NULL,
  fail_count INTEGER NOT NULL DEFAULT 0,
  locked_until TIMESTAMPTZ,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS rate_limits (
  rate_key VARCHAR(160) PRIMARY KEY,
  hits INTEGER NOT NULL DEFAULT 1,
  window_start TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS rate_items (
  id VARCHAR(64) PRIMARY KEY,
  category_id INTEGER NOT NULL,
  category_title VARCHAR(180) NOT NULL,
  service_name VARCHAR(180) NOT NULL,
  price_text VARCHAR(80) NOT NULL,
  sort_order INTEGER NOT NULL DEFAULT 0,
  updated_by VARCHAR(60) DEFAULT 'admin',
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_rate_items_cat ON rate_items (category_id, sort_order);
