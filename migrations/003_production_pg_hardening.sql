-- Migration 003: Production PostgreSQL Hardening (Sessions, Duplicate Prevention, Nullable Receipt FK, Product Slots)

ALTER TABLE customers
  ADD COLUMN IF NOT EXISTS active_session_id VARCHAR(64) DEFAULT '',
  ADD COLUMN IF NOT EXISTS password_changed_at TIMESTAMPTZ;

ALTER TABLE products
  ALTER COLUMN id TYPE VARCHAR(64),
  ADD COLUMN IF NOT EXISTS stored_file VARCHAR(255) DEFAULT '',
  ADD COLUMN IF NOT EXISTS replace_index INTEGER;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'uq_products_category_slot') THEN
    ALTER TABLE products ADD CONSTRAINT uq_products_category_slot UNIQUE (category, replace_index);
  END IF;
END $$;

ALTER TABLE inquiries
  ADD COLUMN IF NOT EXISTS dedupe_key VARCHAR(128);

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'uq_inquiries_dedupe_key') THEN
    ALTER TABLE inquiries ADD CONSTRAINT uq_inquiries_dedupe_key UNIQUE (dedupe_key);
  END IF;
END $$;

ALTER TABLE complaints
  ADD COLUMN IF NOT EXISTS name VARCHAR(120) DEFAULT '';

ALTER TABLE customer_documents
  ALTER COLUMN customer_id DROP NOT NULL,
  ADD COLUMN IF NOT EXISTS direction VARCHAR(30) NOT NULL DEFAULT 'customer_to_admin',
  ADD COLUMN IF NOT EXISTS ext VARCHAR(16) NOT NULL DEFAULT '.pdf',
  ADD COLUMN IF NOT EXISTS uploaded_by VARCHAR(40) DEFAULT 'customer';

ALTER TABLE customer_documents DROP CONSTRAINT IF EXISTS customer_documents_customer_id_fkey;
ALTER TABLE customer_documents
  ADD CONSTRAINT customer_documents_customer_id_fkey
  FOREIGN KEY (customer_id) REFERENCES customers(id) ON DELETE SET NULL;
