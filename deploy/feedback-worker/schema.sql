-- D1 schema for the encrypp-inv feedback Worker (D1 is SQLite).
-- Apply with: wrangler d1 execute encryp-feedback --remote --file=schema.sql
--
-- What is stored, and what is not:
--   * no IP address, no user agent, no version, no contact, no account id;
--   * the receipt id is stored only as a SHA-256 hash, so a copy of this table
--     does not let anyone delete reviews (the user keeps the receipt id);
--   * the date of a review is stored as a UTC day, not a timestamp.

-- One row per review. Rows older than 12 months are deleted by the scheduled
-- job (src/index.ts, purge in src/store.ts).
CREATE TABLE IF NOT EXISTS reviews (
  receipt_hash TEXT PRIMARY KEY,                       -- hex SHA-256 of the receipt id
  created_day  TEXT NOT NULL,                          -- 'YYYY-MM-DD', UTC
  rating       TEXT NOT NULL CHECK (rating IN ('good', 'okay', 'bad')),
  comment      TEXT CHECK (comment IS NULL OR length(comment) <= 1000)
) WITHOUT ROWID;

-- Anonymous counts per day and rating. Kept forever; they hold no text.
CREATE TABLE IF NOT EXISTS counts (
  day    TEXT NOT NULL,
  rating TEXT NOT NULL CHECK (rating IN ('good', 'okay', 'bad')),
  n      INTEGER NOT NULL,
  PRIMARY KEY (day, rating)
) WITHOUT ROWID;

-- Per-source rate limit. bucket is a truncated HMAC of the connecting address
-- under a key that changes every hour (key = RATE_SECRET + hour number), so the
-- value cannot be turned back into an address, cannot be linked across hours,
-- and the rows are deleted after about two hours. The address itself is never
-- written anywhere.
CREATE TABLE IF NOT EXISTS rate (
  bucket TEXT NOT NULL,
  win    INTEGER NOT NULL,                             -- hour number since the Unix epoch
  n      INTEGER NOT NULL,
  PRIMARY KEY (bucket, win)
) WITHOUT ROWID;

-- Global write cap, so the D1 free quota (100,000 writes a day) cannot be used
-- up by an attacker. When the cap is reached only new reviews are refused.
CREATE TABLE IF NOT EXISTS daily (
  day TEXT PRIMARY KEY,
  n   INTEGER NOT NULL
) WITHOUT ROWID;
