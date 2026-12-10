-- Keyzen D1 schema (initial).
-- Applied with: wrangler d1 execute keyzen --file=schema.sql
-- All timestamps are Unix seconds (integers), matching the HKP wire format.

PRAGMA foreign_keys = ON;

-- One row per transferable public key.
CREATE TABLE IF NOT EXISTS keys (
  fpr            TEXT PRIMARY KEY,          -- uppercase hex, 40 chars (v4)
  keyid          TEXT NOT NULL,             -- last 16 hex of fpr
  version        INTEGER NOT NULL,
  algo           INTEGER NOT NULL,
  bits           INTEGER NOT NULL,
  created        INTEGER NOT NULL,
  expires        INTEGER NOT NULL DEFAULT 0, -- 0 = never
  revoked        INTEGER NOT NULL DEFAULT 0,
  -- opaque, immutable R2 object key; contains the content hash
  r2_key         TEXT NOT NULL,
  sha256         TEXT NOT NULL,
  size           INTEGER NOT NULL,
  packet_count   INTEGER NOT NULL,
  -- optimistic concurrency: bumped on every successful merge
  version_no     INTEGER NOT NULL DEFAULT 1,
  uploaded_at    INTEGER NOT NULL,
  updated_at     INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_keys_keyid ON keys (keyid);

-- One row per user ID.
CREATE TABLE IF NOT EXISTS key_uids (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  key_fpr    TEXT NOT NULL REFERENCES keys (fpr) ON DELETE CASCADE,
  uid        TEXT NOT NULL,             -- exact bytes as uploaded (utf-8 text)
  uid_norm   TEXT NOT NULL,             -- lowercase, collapsed whitespace
  email      TEXT,                      -- extracted address, lowercase, or NULL
  created    INTEGER NOT NULL DEFAULT 0,
  expires    INTEGER NOT NULL DEFAULT 0,
  revoked    INTEGER NOT NULL DEFAULT 0,
  -- Visibility. Only 'verified' is ever published (indexable, searchable,
  -- returned by by-email / WKD). 'pending' means "stored but not yet proven".
  -- 'unlisted' means "verified but the owner asked to stay out of search".
  pool       TEXT NOT NULL DEFAULT 'pending',
  UNIQUE (key_fpr, uid)
);

CREATE INDEX IF NOT EXISTS idx_uids_fpr   ON key_uids (key_fpr);
CREATE INDEX IF NOT EXISTS idx_uids_email ON key_uids (email);
CREATE INDEX IF NOT EXISTS idx_uids_norm  ON key_uids (uid_norm);

-- Packet-level dedupe: lets a re-upload merge incrementally instead of
-- replacing bytes, and lets us detect "nothing changed" cheaply.
CREATE TABLE IF NOT EXISTS key_packets (
  key_fpr        TEXT NOT NULL REFERENCES keys (fpr) ON DELETE CASCADE,
  packet_sha256  TEXT NOT NULL,
  PRIMARY KEY (key_fpr, packet_sha256)
) WITHOUT ROWID;

-- Full-text index over searchable user IDs. Only 'verified' UIDs are copied
-- here; 'pending' and 'unlisted' never reach it.
CREATE VIRTUAL TABLE IF NOT EXISTS key_fts USING fts5 (
  uid_norm,
  fpr UNINDEXED,
  tokenize = 'unicode61 remove_diacritics 2'
);

-- Audit trail for uploads; also the data source for abuse detection.
CREATE TABLE IF NOT EXISTS uploads (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  at         INTEGER NOT NULL,
  ip_hash    TEXT,
  fpr        TEXT,
  status     TEXT NOT NULL,   -- 'inserted' | 'updated' | 'duplicate' | 'invalid' | 'rejected'
  detail     TEXT
);

CREATE INDEX IF NOT EXISTS idx_uploads_at ON uploads (at);

-- Server-side statistics shown at /pks/stats (we return 501 on the HKP op,
-- but the JSON endpoint is still useful for operators).
CREATE TABLE IF NOT EXISTS meta (
  k TEXT PRIMARY KEY,
  v TEXT NOT NULL
);

-- WKD lookup table: hash = z-base-32(SHA-1(lowercase(local-part))), 32 chars.
-- Only populated for UIDs in the 'verified' pool.
CREATE TABLE IF NOT EXISTS wkd (
  hash TEXT PRIMARY KEY,
  fpr  TEXT NOT NULL REFERENCES keys (fpr) ON DELETE CASCADE
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS idx_wkd_fpr ON wkd (fpr);
