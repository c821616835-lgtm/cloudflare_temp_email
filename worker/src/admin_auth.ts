import { Context, MiddlewareHandler } from 'hono';
import { Jwt } from 'hono/utils/jwt';

import i18n from './i18n';

export const ADMIN_AUTH_FAILURE_LIMIT = 5;
export const ADMIN_AUTH_LOCKOUT_SECONDS = 15 * 60;

const FAILURE_KEY_PREFIX = 'admin_auth_failures:';
// ';' sorts right after ':', so [prefix, end) covers exactly the prefixed keys
const FAILURE_KEY_END = 'admin_auth_failures;';
const WINDOW_MODIFIER = `-${ADMIN_AUTH_LOCKOUT_SECONDS} seconds`;

const SETTINGS_TABLE_SQL = `CREATE TABLE IF NOT EXISTS settings (`
    + ` key TEXT PRIMARY KEY,`
    + ` value TEXT,`
    + ` created_at DATETIME DEFAULT CURRENT_TIMESTAMP,`
    + ` updated_at DATETIME DEFAULT CURRENT_TIMESTAMP`
    + `)`;

const failureKey = (c: Context<HonoCustomType>): string => {
    const ip = c.req.raw.headers.get("cf-connecting-ip") || "unknown";
    return `${FAILURE_KEY_PREFIX}${ip}`;
}

const reserveAttempt = async (c: Context<HonoCustomType>, key: string): Promise<number> => {
    const value = await c.env.DB.prepare(
        `INSERT INTO settings (key, value, created_at, updated_at)`
        + ` VALUES (?, '1', datetime('now'), datetime('now'))`
        + ` ON CONFLICT(key) DO UPDATE SET`
        + ` value = CASE WHEN settings.created_at > datetime('now', ?)`
        + ` THEN CAST(CAST(settings.value AS INTEGER) + 1 AS TEXT) ELSE '1' END,`
        + ` created_at = CASE WHEN settings.created_at > datetime('now', ?)`
        + ` THEN settings.created_at ELSE datetime('now') END,`
        + ` updated_at = datetime('now')`
        + ` RETURNING value`
    ).bind(key, WINDOW_MODIFIER, WINDOW_MODIFIER).first<string>("value");
    return parseInt(value || "0", 10);
}

const releaseAttempt = async (c: Context<HonoCustomType>, key: string): Promise<void> => {
    await c.env.DB.prepare(
        `UPDATE settings SET value = CAST(MAX(CAST(value AS INTEGER) - 1, 0) AS TEXT)`
        + ` WHERE key = ?`
    ).bind(key).run();
}

const purgeExpiredFailures = async (c: Context<HonoCustomType>): Promise<void> => {
    await c.env.DB.prepare(
        `DELETE FROM settings WHERE key >= ? AND key < ? AND created_at <= datetime('now', ?)`
    ).bind(FAILURE_KEY_PREFIX, FAILURE_KEY_END, WINDOW_MODIFIER).run();
}

/**
 * Checks an x-admin-auth value against the configured admin passwords with a
 * per-IP failure budget. The attempt is counted atomically before the password
 * is compared, so concurrent guesses cannot all be evaluated against one
 * unlocked read: only the first ADMIN_AUTH_FAILURE_LIMIT attempts in a window
 * are compared, and only wrong ones keep their slot.
 */
export const checkAdminPassword = async (
    c: Context<HonoCustomType>, adminAuth: string, adminPasswords: string[]
): Promise<"ok" | "wrong" | "locked"> => {
    const key = failureKey(c);
    let attempt: number;
    try {
        attempt = await reserveAttempt(c, key);
    } catch (e) {
        // the settings table is part of the schema, but an uninitialized DB
        // must still allow the admin to reach /admin/db_initialize
        if (!String((e as Error)?.message).includes("no such table")) throw e;
        await c.env.DB.prepare(SETTINGS_TABLE_SQL).run();
        attempt = await reserveAttempt(c, key);
    }
    if (attempt > ADMIN_AUTH_FAILURE_LIMIT) {
        await releaseAttempt(c, key);
        return "locked";
    }
    if (adminPasswords.includes(adminAuth)) {
        await releaseAttempt(c, key);
        return "ok";
    }
    await purgeExpiredFailures(c);
    return "wrong";
}

/**
 * Returns true for a valid admin role access token, a message for a token
 * that is present but rejected, or null when no role token applies.
 */
export const verifyAdminRoleToken = async (
    c: Context<HonoCustomType>
): Promise<true | string | null> => {
    const msgs = i18n.getMessagesbyContext(c);
    const accessToken = c.req.raw.headers.get("x-user-access-token");
    if (!c.env.ADMIN_USER_ROLE || !accessToken) return null;
    try {
        const payload = await Jwt.verify(accessToken, c.env.JWT_SECRET, "HS256");
        // exp is in seconds
        if (!payload.exp || payload.exp < Math.floor(Date.now() / 1000)) {
            return msgs.UserAcceesTokenExpiredMsg;
        }
        if (payload.user_role !== c.env.ADMIN_USER_ROLE) {
            return msgs.UserRoleIsNotAdminMsg;
        }
        return true;
    } catch (e) {
        console.error(e);
    }
    return null;
}

/**
 * For admin routes that hand out mailbox or account credentials or stored
 * secrets: the admin password alone is not enough, the caller must also
 * present an admin role access token.
 */
export const requireAdminRole: MiddlewareHandler<HonoCustomType> = async (c, next) => {
    const method = c.get("adminAuthMethod");
    if (method === "role" || method === "disabled") {
        await next();
        return;
    }
    const msgs = i18n.getMessagesbyContext(c);
    return c.text(msgs.AdminRoleRequiredMsg, 401);
}
