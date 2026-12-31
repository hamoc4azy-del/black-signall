CREATE TABLE IF NOT EXISTS users (
  id BIGSERIAL PRIMARY KEY, email TEXT NOT NULL UNIQUE CHECK (char_length(email) <= 254),
  password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user','admin')),
  plan TEXT NOT NULL DEFAULT 'free' CHECK (plan IN ('free','pro','advanced','business')),
  plan_expires_at TIMESTAMPTZ, created_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY, user_id BIGINT NOT NULL REFERENCES users ON DELETE CASCADE,
  csrf TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now(), last_seen TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS targets (
  id BIGSERIAL PRIMARY KEY, user_id BIGINT NOT NULL REFERENCES users ON DELETE CASCADE,
  host TEXT NOT NULL, token TEXT NOT NULL, verified_at TIMESTAMPTZ, method TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(), UNIQUE (user_id, host));
CREATE TABLE IF NOT EXISTS scans (
  id BIGSERIAL PRIMARY KEY, user_id BIGINT NOT NULL REFERENCES users ON DELETE CASCADE,
  host TEXT NOT NULL, status TEXT NOT NULL CHECK (status IN ('queued','running','completed','failed')),
  progress INT NOT NULL DEFAULT 0, stage TEXT NOT NULL DEFAULT 'Queued', result JSONB, error TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(), finished_at TIMESTAMPTZ);
CREATE INDEX IF NOT EXISTS scans_user ON scans (user_id, id DESC);
CREATE UNIQUE INDEX IF NOT EXISTS one_active_scan ON scans (user_id) WHERE status IN ('queued','running');
CREATE TABLE IF NOT EXISTS audit_log (
  id BIGSERIAL PRIMARY KEY, at TIMESTAMPTZ NOT NULL DEFAULT now(), user_id BIGINT, ip TEXT, action TEXT NOT NULL, detail TEXT);
CREATE TABLE IF NOT EXISTS rate_limits (
  key TEXT NOT NULL, window_start BIGINT NOT NULL, count INT NOT NULL DEFAULT 0,
  PRIMARY KEY (key, window_start));
CREATE TABLE IF NOT EXISTS incidents (
  id BIGSERIAL PRIMARY KEY, kind TEXT NOT NULL CHECK (kind IN ('site_down','site_up')),
  detail TEXT, created_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE INDEX IF NOT EXISTS incidents_recent ON incidents (id DESC);
CREATE TABLE IF NOT EXISTS payments (
  id BIGSERIAL PRIMARY KEY, user_id BIGINT NOT NULL REFERENCES users ON DELETE CASCADE,
  phone_from TEXT NOT NULL, amount NUMERIC(10,2) NOT NULL CHECK (amount > 0),
  screenshot BYTEA NOT NULL, screenshot_mime TEXT NOT NULL,
  requested_plan TEXT NOT NULL CHECK (requested_plan IN ('pro','advanced','business')),
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','rejected')),
  note TEXT NOT NULL DEFAULT '', reviewed_at TIMESTAMPTZ, reviewed_by BIGINT REFERENCES users,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE INDEX IF NOT EXISTS payments_recent ON payments (id DESC);
CREATE INDEX IF NOT EXISTS payments_user ON payments (user_id, id DESC);
-- Safe to re-run: CREATE TABLE above only fires on a brand new database, so an already-
-- deployed `users` table (from before `role` existed) needs its own idempotent migration.
ALTER TABLE users ADD COLUMN IF NOT EXISTS role TEXT NOT NULL DEFAULT 'user';
ALTER TABLE users ADD COLUMN IF NOT EXISTS plan TEXT NOT NULL DEFAULT 'free';
ALTER TABLE users ADD COLUMN IF NOT EXISTS plan_expires_at TIMESTAMPTZ;
-- Ownership of a target used to be proven automatically (DNS TXT / .well-known file / meta
-- tag -- see git history of authorization.py). That's replaced by manual admin review: a user
-- claims ownership, an admin looks at the site and approves or rejects the claim, the same
-- pending/approved/rejected shape already used for `payments` above.
ALTER TABLE targets ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'pending';
ALTER TABLE targets DROP CONSTRAINT IF EXISTS targets_status_check;
ALTER TABLE targets ADD CONSTRAINT targets_status_check CHECK (status IN ('pending','approved','rejected'));
ALTER TABLE targets ADD COLUMN IF NOT EXISTS note TEXT NOT NULL DEFAULT '';
ALTER TABLE targets ADD COLUMN IF NOT EXISTS reviewed_at TIMESTAMPTZ;
ALTER TABLE targets ADD COLUMN IF NOT EXISTS reviewed_by BIGINT REFERENCES users;
-- Every target added before this migration has no admin decision on it yet, so it starts
-- back at 'pending' rather than silently grandfathered in as 'approved'.
UPDATE targets SET status = 'pending' WHERE verified_at IS NULL AND status = 'pending';
UPDATE targets SET status = 'approved', reviewed_at = verified_at
  WHERE verified_at IS NOT NULL AND status = 'pending';
-- Self-service password reset: a short-lived, single-use token emailed to the account's
-- address. Only the sha256 of the token is ever stored (same pattern as `sessions.token_hash`
-- for login cookies), so a leaked row in this table alone does not let anyone reset a password.
CREATE TABLE IF NOT EXISTS password_resets (
  id BIGSERIAL PRIMARY KEY, user_id BIGINT NOT NULL REFERENCES users ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE, expires_at TIMESTAMPTZ NOT NULL, used_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE INDEX IF NOT EXISTS password_resets_user ON password_resets (user_id, id DESC);
