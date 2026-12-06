CREATE TABLE IF NOT EXISTS telegram_address_binding (
    id INTEGER PRIMARY KEY,
    user_id TEXT NOT NULL,
    address TEXT NOT NULL,
    jwt TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(user_id, jwt)
);
