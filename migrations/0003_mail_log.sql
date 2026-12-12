-- Delivery log for verification mail.
--
-- Before this table, a failed send left no trace: sendMail() ran inside
-- ctx.waitUntil(), the HTTP response had already returned 202, and the only
-- record was a console.error line that requires an authenticated log tail to
-- read. Diagnosing "I never got the email" meant catching a live failure.
--
-- Every attempt now writes one row, success or failure. A single query answers
-- where a message went:
--
--   SELECT datetime(at,'unixepoch') AS t, to_addr, ok, error
--     FROM mail_log ORDER BY at DESC LIMIT 20;
--
-- Deliberately no foreign key to keys(fpr): the log must survive a key being
-- removed, because the interesting failures are often about imports that were
-- rolled back or replaced.

CREATE TABLE IF NOT EXISTS mail_log (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  at         INTEGER NOT NULL,           -- unix seconds
  to_addr    TEXT NOT NULL,              -- recipient, lowercase
  fpr        TEXT,                       -- key being verified, when known
  ok         INTEGER NOT NULL,           -- 1 delivered to the relay, 0 failed
  error      TEXT,                       -- failure reason, NULL on success
  smtp_host  TEXT,                       -- which relay was attempted
  smtp_port  INTEGER,
  -- ms spent in the SMTP conversation; NULL when it failed before timing
  duration_ms INTEGER
);

-- The common query is "recent attempts", and the second is "attempts for this
-- address". Both are covered without a full scan.
CREATE INDEX IF NOT EXISTS idx_mail_log_at   ON mail_log (at DESC);
CREATE INDEX IF NOT EXISTS idx_mail_log_addr ON mail_log (to_addr, at DESC);
