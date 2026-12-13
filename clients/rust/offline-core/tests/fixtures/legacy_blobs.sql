CREATE TABLE IF NOT EXISTS oc_blob_write_handles (
  handle TEXT PRIMARY KEY, sha256 TEXT NOT NULL, size INTEGER NOT NULL,
  next_offset INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS oc_blob_write_chunks (
  handle TEXT NOT NULL, offset INTEGER NOT NULL, bytes BLOB NOT NULL,
  PRIMARY KEY(handle,offset));
CREATE TABLE IF NOT EXISTS oc_recovery_blobs (
  sha256 TEXT PRIMARY KEY, size INTEGER NOT NULL, ref_count INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL, last_read INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS oc_recovery_blob_chunks (
  sha256 TEXT NOT NULL, offset INTEGER NOT NULL, bytes BLOB NOT NULL,
  PRIMARY KEY(sha256,offset));
CREATE TABLE IF NOT EXISTS oc_blob_read_handles (
  handle TEXT PRIMARY KEY, sha256 TEXT NOT NULL, size INTEGER NOT NULL,
  created_at INTEGER NOT NULL);
