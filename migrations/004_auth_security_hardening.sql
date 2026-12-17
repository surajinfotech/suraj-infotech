-- Migration 004: Production Authentication, Session Rotation, Durable Lockout & Rate Limiting

ALTER TABLE customers
  ADD COLUMN IF NOT EXISTS must_change_password BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE sessions
  ADD COLUMN IF NOT EXISTS user_agent_hash CHAR(64) DEFAULT '';

ALTER TABLE otp_requests
  ADD COLUMN IF NOT EXISTS last_sent_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  ADD COLUMN IF NOT EXISTS resend_count INTEGER NOT NULL DEFAULT 1;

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
