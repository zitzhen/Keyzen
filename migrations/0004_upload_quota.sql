-- Public upload accounting.
--
-- v2 opens submission to anyone, so the write path that was previously
-- operator-only now needs its own budget. This table is the source for the
-- per-network upload cap: five per hour.
--
-- The existing `uploads` audit table records every attempt including failures,
-- which is the wrong denominator for a quota -- a client that submits garbage
-- twenty times would exhaust its allowance without ever storing a key. These
-- rows are written only when material was actually accepted for storage.
--
-- ip_key is a hashed address, never the address itself.

CREATE TABLE IF NOT EXISTS upload_quota (
  id        INTEGER PRIMARY KEY AUTOINCREMENT,
  ip_key    TEXT NOT NULL,
  at        INTEGER NOT NULL,        -- unix seconds
  fpr       TEXT NOT NULL,
  -- number of keys in the submission that actually landed (inserted+updated)
  accepted  INTEGER NOT NULL DEFAULT 1
);

-- The quota query is "count accepted submissions for this network since T",
-- so the index leads with the hashed address and carries the timestamp.
CREATE INDEX IF NOT EXISTS idx_upload_quota ON upload_quota (ip_key, at);
