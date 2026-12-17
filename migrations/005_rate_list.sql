-- 005_rate_list.sql — Editable Shop Rate List (10 Categories)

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
