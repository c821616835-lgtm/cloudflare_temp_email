import { Context } from 'hono';

export const MAX_LOGIN_ATTEMPTS = 5;
export const LOGIN_ATTEMPT_WINDOW_SECONDS = 15 * 60;

const CREATE_LOGIN_ATTEMPTS_TABLE = `CREATE TABLE IF NOT EXISTS login_attempts (`
    + ` key TEXT PRIMARY KEY,`
    + ` attempts INTEGER NOT NULL DEFAULT 0,`
    + ` window_start INTEGER NOT NULL,`
    + ` updated_at DATETIME DEFAULT CURRENT_TIMESTAMP`
    + `)`;

const incrementAttempts = async (
    c: Context<HonoCustomType>, key: string
): Promise<number | null> => {
    const now = Math.floor(Date.now() / 1000);
    const windowExpiredBefore = now - LOGIN_ATTEMPT_WINDOW_SECONDS;
    return await c.env.DB.prepare(
        `INSERT INTO login_attempts (key, attempts, window_start) VALUES (?, 1, ?)`
        + ` ON CONFLICT(key) DO UPDATE SET`
        + ` attempts = CASE WHEN window_start <= ? THEN 1 ELSE attempts + 1 END,`
        + ` window_start = CASE WHEN window_start <= ? THEN excluded.window_start ELSE window_start END,`
        + ` updated_at = datetime('now')`
        + ` RETURNING attempts`
    ).bind(key, now, windowExpiredBefore, windowExpiredBefore).first<number>("attempts");
}

/**
 * Consumes one login attempt for `key` before the password is compared.
 * The increment and the read are one statement, so concurrent guesses
 * cannot all observe the same count. Returns false once the account has
 * used MAX_LOGIN_ATTEMPTS in the current window.
 */
export const reserveLoginAttempt = async (
    c: Context<HonoCustomType>, key: string
): Promise<boolean> => {
    let attempts: number | null;
    try {
        attempts = await incrementAttempts(c, key);
    } catch (e) {
        if (!(e as Error)?.message?.includes("no such table")) {
            throw e;
        }
        await c.env.DB.prepare(CREATE_LOGIN_ATTEMPTS_TABLE).run();
        attempts = await incrementAttempts(c, key);
    }
    if (typeof attempts !== "number") {
        return false;
    }
    return attempts <= MAX_LOGIN_ATTEMPTS;
}

export const clearLoginAttempts = async (
    c: Context<HonoCustomType>, key: string
): Promise<void> => {
    await c.env.DB.prepare(
        `DELETE FROM login_attempts WHERE key = ?`
    ).bind(key).run();
}
