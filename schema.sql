-- SecureLogin Monitor database schema (SQLite).
-- Run on every start with CREATE ... IF NOT EXISTS, so it is safe to repeat.

CREATE TABLE IF NOT EXISTS users (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    -- COLLATE NOCASE: "Admin" and "admin" count as the same username.
    username          TEXT NOT NULL UNIQUE COLLATE NOCASE,
    -- Only the bcrypt hash is stored. The salt is inside the hash string.
    password_hash     TEXT NOT NULL,
    -- Least privilege: everyone is 'user' unless the CLI makes them 'admin'.
    role              TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin')),
    -- Set when the account is locked after too many bad passwords (UTC text).
    locked_until      TEXT,
    -- Failures older than this are ignored by the lockout counter.
    -- Moved forward on a successful login, on a lock and on an admin unlock.
    failures_reset_at TEXT NOT NULL,
    created_at        TEXT NOT NULL
);

-- The audit log: one row per login attempt, good or bad.
CREATE TABLE IF NOT EXISTS login_attempts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          TEXT NOT NULL,          -- UTC, e.g. 2026-12-03T10:15:02.123456Z
    username    TEXT NOT NULL,          -- what was typed (may not be a real user)
    user_id     INTEGER REFERENCES users(id),  -- NULL when no such user
    ip          TEXT NOT NULL,
    user_agent  TEXT NOT NULL,          -- truncated to 200 characters
    success     INTEGER NOT NULL CHECK (success IN (0, 1)),
    reason      TEXT NOT NULL           -- ok, bad_password, unknown_user, locked,
                                        -- rate_limited, csrf_failure, invalid_input
);

CREATE INDEX IF NOT EXISTS idx_attempts_ip_ts   ON login_attempts (ip, ts);
CREATE INDEX IF NOT EXISTS idx_attempts_user_ts ON login_attempts (user_id, ts);
