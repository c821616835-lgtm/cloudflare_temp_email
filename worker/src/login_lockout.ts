import { Context } from 'hono';

// Failures allowed before the account is locked; each further failure doubles the lock.
const MAX_FAILURES_BEFORE_LOCK = 5;
const BASE_LOCK_SECONDS = 15 * 60;
const MAX_LOCK_SECONDS = 24 * 60 * 60;

export const LOGIN_ATTEMPTS_TABLE_QUERY = `CREATE TABLE IF NOT EXISTS login_attempts (
    attempt_key TEXT PRIMARY KEY,
    failed_count INTEGER NOT NULL DEFAULT 0,
    locked_until INTEGER NOT NULL DEFAULT 0,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
)`;

export const userAttemptKey = (userId: unknown) => `user:${userId}`;
export const addressAttemptKey = (addressId: unknown) => `address:${addressId}`;

const withLoginAttemptsTable = async <T>(
    c: Context<HonoCustomType>, action: () => Promise<T>
): Promise<T> => {
    try {
        return await action();
    } catch (e) {
        // databases initialized before this table existed get it on first use
        if (!(e as Error)?.message?.includes("no such table")) throw e;
        await c.env.DB.prepare(LOGIN_ATTEMPTS_TABLE_QUERY).run();
        return await action();
    }
}

/**
 * Counts one login attempt against the account before its password is checked.
 * The increment and the lock check are a single statement, so concurrent
 * requests cannot exceed the allowed number of attempts.
 * Returns false when the account is locked; the password must not be checked then.
 */
export const reserveLoginAttempt = async (
    c: Context<HonoCustomType>, key: string
): Promise<boolean> => {
    const now = Math.floor(Date.now() / 1000);
    const row = await withLoginAttemptsTable(c, () => c.env.DB.prepare(
        `INSERT INTO login_attempts (attempt_key, failed_count, locked_until, updated_at)`
        + ` VALUES (?1, 1, CASE WHEN 1 >= ?3 THEN ?2 + ?4 ELSE 0 END, datetime('now'))`
        + ` ON CONFLICT(attempt_key) DO UPDATE SET`
        + ` failed_count = failed_count + 1,`
        + ` locked_until = CASE WHEN failed_count + 1 >= ?3`
        + ` THEN ?2 + min(?5, ?4 << min(failed_count + 1 - ?3, 16))`
        + ` ELSE 0 END,`
        + ` updated_at = datetime('now')`
        + ` WHERE locked_until <= ?2`
        + ` RETURNING failed_count`
    ).bind(
        key, now, MAX_FAILURES_BEFORE_LOCK, BASE_LOCK_SECONDS, MAX_LOCK_SECONDS
    ).first());
    return !!row;
}

export const clearLoginAttempts = async (
    c: Context<HonoCustomType>, key: string
): Promise<void> => {
    await withLoginAttemptsTable(c, () => c.env.DB.prepare(
        `DELETE FROM login_attempts WHERE attempt_key = ?`
    ).bind(key).run());
}
