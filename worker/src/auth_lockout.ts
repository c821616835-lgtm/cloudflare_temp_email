import { Context } from 'hono';

export type SharedPasswordScope = "site" | "admin";
export type SharedPasswordResult = "ok" | "invalid" | "locked";

export const MAX_SHARED_PASSWORD_FAILURES = 5;
// a client stays locked until it has sent no wrong password for this long
export const SHARED_PASSWORD_LOCKOUT_SECONDS = 60 * 60;

const CREATE_TABLE_QUERY = `CREATE TABLE IF NOT EXISTS auth_failures (
    key TEXT PRIMARY KEY,
    failures INTEGER NOT NULL DEFAULT 0,
    last_failed_at INTEGER NOT NULL
)`;

// cf-connecting-ip is set by Cloudflare and cannot be supplied by the caller,
// unlike X-Forwarded-For. IPv6 clients usually control a whole /64, so they are
// grouped by that prefix.
const getClientKey = (c: Context<HonoCustomType>): string => {
    const ip = c.req.raw.headers.get("cf-connecting-ip")?.trim().toLowerCase();
    if (!ip) return "unknown";
    if (!ip.includes(":")) return ip;
    if (ip.includes(".")) return ip.slice(ip.lastIndexOf(":") + 1);
    const [head, tail] = ip.split("::");
    const headParts = head ? head.split(":") : [];
    const tailParts = tail ? tail.split(":") : [];
    const groups = tail === undefined
        ? headParts
        : [
            ...headParts,
            ...Array(Math.max(0, 8 - headParts.length - tailParts.length)).fill("0"),
            ...tailParts,
        ];
    return groups.slice(0, 4)
        .map((group) => parseInt(group || "0", 16).toString(16))
        .join(":") + "::/64";
};

const isMissingTableError = (e: unknown): boolean => {
    return String((e as Error)?.message ?? e).includes("no such table");
};

const recordFailure = async (
    c: Context<HonoCustomType>, key: string, now: number
): Promise<number> => {
    const expiredBefore = now - SHARED_PASSWORD_LOCKOUT_SECONDS;
    // one statement so concurrent failures cannot overwrite each other's count
    const statement = () => c.env.DB.prepare(
        `INSERT INTO auth_failures (key, failures, last_failed_at) VALUES (?, 1, ?)`
        + ` ON CONFLICT(key) DO UPDATE SET`
        + ` failures = CASE WHEN auth_failures.last_failed_at <= ? THEN 1`
        + ` ELSE auth_failures.failures + 1 END,`
        + ` last_failed_at = excluded.last_failed_at`
        + ` RETURNING failures`
    ).bind(key, now, expiredBefore).first<number>("failures");
    try {
        return await statement() ?? 1;
    } catch (e) {
        if (!isMissingTableError(e)) throw e;
        await c.env.DB.prepare(CREATE_TABLE_QUERY).run();
        return await statement() ?? 1;
    }
};

const getRecentFailures = async (
    c: Context<HonoCustomType>, key: string, now: number
): Promise<number> => {
    try {
        const failures = await c.env.DB.prepare(
            `SELECT failures FROM auth_failures WHERE key = ? AND last_failed_at > ?`
        ).bind(key, now - SHARED_PASSWORD_LOCKOUT_SECONDS).first<number>("failures");
        return failures ?? 0;
    } catch (e) {
        // no failure has ever been recorded if the table does not exist yet
        if (isMissingTableError(e)) return 0;
        throw e;
    }
};

/**
 * Checks a presented shared password (PASSWORDS or ADMIN_PASSWORDS) and counts
 * wrong ones per client. Once a client has MAX_SHARED_PASSWORD_FAILURES recent
 * failures it is "locked", whether or not the password it presents is correct.
 */
export const checkSharedPassword = async (
    c: Context<HonoCustomType>,
    scope: SharedPasswordScope,
    passwords: string[],
    presented: string,
): Promise<SharedPasswordResult> => {
    const key = `${scope}|${getClientKey(c)}`;
    const now = Math.floor(Date.now() / 1000);
    if (!passwords.includes(presented)) {
        const failures = await recordFailure(c, key, now);
        return failures > MAX_SHARED_PASSWORD_FAILURES ? "locked" : "invalid";
    }
    const failures = await getRecentFailures(c, key, now);
    return failures >= MAX_SHARED_PASSWORD_FAILURES ? "locked" : "ok";
};
