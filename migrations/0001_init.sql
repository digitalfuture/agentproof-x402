-- AgentProof D1 Schema: Cryptographic Receipts & Request Metrics

CREATE TABLE IF NOT EXISTS receipts (
  receipt_id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  subject_key TEXT NOT NULL,
  target_url TEXT,
  http_status INTEGER,
  title TEXT,
  content_sha256 TEXT NOT NULL,
  excerpt TEXT NOT NULL DEFAULT '',
  numbers_json TEXT NOT NULL DEFAULT '[]',
  payload_json TEXT NOT NULL,
  signature_b64 TEXT NOT NULL,
  key_id TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_receipts_subject_created
  ON receipts (subject_key, created_at DESC);

CREATE TABLE IF NOT EXISTS request_metrics (
  day TEXT NOT NULL,
  route TEXT NOT NULL,
  paid_calls INTEGER NOT NULL DEFAULT 0,
  free_calls INTEGER NOT NULL DEFAULT 0,
  challenges_402 INTEGER NOT NULL DEFAULT 0,
  errors INTEGER NOT NULL DEFAULT 0,
  revenue_micro_usdc INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (day, route)
);
