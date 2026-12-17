-- Suraj Infotech — Migration 006: Document 5-download Admin auto-shred & 30-day Receipt retention
ALTER TABLE customer_documents
  ADD COLUMN IF NOT EXISTS admin_download_count INTEGER NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS last_admin_download_at TIMESTAMPTZ;

UPDATE customer_documents
SET expires_at = created_at + INTERVAL '30 days'
WHERE doc_type = 'receipt' AND expires_at IS NULL;
