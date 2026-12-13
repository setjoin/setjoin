CREATE TABLE IF NOT EXISTS recovery_artifacts (
  artifact_identity TEXT PRIMARY KEY,
  message_id TEXT NOT NULL,
  account_id TEXT NOT NULL,
  mailbox_id TEXT NOT NULL,
  installation_id TEXT NOT NULL,
  raw_sha256 TEXT NOT NULL,
  raw_size INTEGER NOT NULL,
  received_at INTEGER NOT NULL,
  timeline_generation TEXT NOT NULL,
  boot_epoch TEXT NOT NULL,
  state_watermark TEXT NOT NULL,
  receipt TEXT NOT NULL,
  eligibility TEXT NOT NULL DEFAULT 'received',
  verified_at INTEGER NOT NULL,
  retained_until INTEGER,
  status TEXT NOT NULL DEFAULT 'covered'
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_recovery_artifacts_message ON recovery_artifacts(account_id, message_id, raw_sha256);
CREATE INDEX IF NOT EXISTS idx_recovery_artifacts_received ON recovery_artifacts(received_at DESC);
CREATE TABLE IF NOT EXISTS recovery_artifact_items (
  artifact_identity TEXT NOT NULL,
  item_id TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  size INTEGER NOT NULL,
  role TEXT NOT NULL,
  PRIMARY KEY (artifact_identity, item_id),
  FOREIGN KEY (artifact_identity) REFERENCES recovery_artifacts(artifact_identity) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS recovery_uploads (
  artifact_identity TEXT NOT NULL,
  incident_id TEXT NOT NULL,
  session_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  device_id TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (artifact_identity, incident_id),
  UNIQUE (session_id),
  FOREIGN KEY (artifact_identity) REFERENCES recovery_artifacts(artifact_identity) ON DELETE CASCADE
);
