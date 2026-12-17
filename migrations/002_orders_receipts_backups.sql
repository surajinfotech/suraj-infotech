-- Migration 002: Product Catalog, Structured Product Enquiries, Order Lifecycle, Receipts, Retention & Backup Metadata

CREATE TABLE IF NOT EXISTS products (
  id VARCHAR(40) PRIMARY KEY,
  category VARCHAR(80) NOT NULL,
  name VARCHAR(140) NOT NULL,
  price_hint VARCHAR(60) DEFAULT '',
  stock_status VARCHAR(30) NOT NULL DEFAULT 'In Stock',
  image_path VARCHAR(255) DEFAULT '',
  active BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_products_category ON products (category);

ALTER TABLE inquiries
  ADD COLUMN IF NOT EXISTS product_category VARCHAR(80) DEFAULT '',
  ADD COLUMN IF NOT EXISTS product_name VARCHAR(140) DEFAULT '',
  ADD COLUMN IF NOT EXISTS product_id VARCHAR(40) DEFAULT '',
  ADD COLUMN IF NOT EXISTS product_image TEXT DEFAULT '',
  ADD COLUMN IF NOT EXISTS quantity INTEGER NOT NULL DEFAULT 1,
  ADD COLUMN IF NOT EXISTS expected_price VARCHAR(60) DEFAULT '',
  ADD COLUMN IF NOT EXISTS address VARCHAR(255) DEFAULT '',
  ADD COLUMN IF NOT EXISTS enquiry_date DATE,
  ADD COLUMN IF NOT EXISTS order_status VARCHAR(30) NOT NULL DEFAULT 'New Enquiry';

DO $$ BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'chk_inquiries_order_status'
  ) THEN
    ALTER TABLE inquiries
      ADD CONSTRAINT chk_inquiries_order_status
      CHECK (order_status IN ('New Enquiry', 'Confirmed Order', 'Processing', 'Ready', 'Delivered', 'Cancelled'));
  END IF;
END $$;
CREATE INDEX IF NOT EXISTS idx_inquiries_order_status ON inquiries (order_status);

ALTER TABLE customer_documents
  ADD COLUMN IF NOT EXISTS doc_type VARCHAR(20) NOT NULL DEFAULT 'upload',
  ADD COLUMN IF NOT EXISTS title VARCHAR(180) DEFAULT '',
  ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ;

DO $$ BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'chk_documents_doc_type'
  ) THEN
    ALTER TABLE customer_documents
      ADD CONSTRAINT chk_documents_doc_type
      CHECK (doc_type IN ('upload', 'receipt'));
  END IF;
END $$;
CREATE INDEX IF NOT EXISTS idx_documents_phone_type ON customer_documents (phone, doc_type, created_at DESC);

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
