-- Email verification tokens.
--
-- Stored in D1, not KV: KV allows only 1,000 writes/day on the Free plan and is
-- eventually consistent (up to 60 s across colos), which is wrong for a token
-- that must be usable immediately after the mail is sent.
--
-- Only the SHA-256 of the token is stored. A database leak must not hand out
-- working verification links.

CREATE TABLE IF NOT EXISTS verify_tokens (
  token_hash  TEXT PRIMARY KEY,       -- hex(SHA-256(token)), 64 chars
  key_fpr     TEXT NOT NULL,
  email       TEXT NOT NULL,          -- lowercase address being verified
  created_at  INTEGER NOT NULL,
  expires_at  INTEGER NOT NULL,
  used_at     INTEGER,                -- NULL until consumed
  attempts    INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS idx_tokens_fpr   ON verify_tokens (key_fpr);
CREATE INDEX IF NOT EXISTS idx_tokens_email ON verify_tokens (email);

-- Rate limiting per address so /request-verify cannot be used as a mail bomb.
CREATE TABLE IF NOT EXISTS verify_requests (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  at         INTEGER NOT NULL,
  email      TEXT NOT NULL,
  ip_hash    TEXT
);

CREATE INDEX IF NOT EXISTS idx_vrequests_email ON verify_requests (email, at);
