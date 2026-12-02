CREATE TABLE IF NOT EXISTS user_verify_counters (
    counter_key TEXT PRIMARY KEY,
    hits INTEGER NOT NULL DEFAULT 0,
    expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_user_verify_counters_expires_at ON user_verify_counters(expires_at);
