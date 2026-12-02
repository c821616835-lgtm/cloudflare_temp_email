import { Context } from 'hono';

export const VERIFY_CODE_TTL_SECONDS = 300;
const MAX_CODE_ATTEMPTS = 5;
const CONSUMED_HITS = 1000000;
const EMAIL_LIMIT_WINDOW_SECONDS = 24 * 60 * 60;
const EMAIL_LIMITS = {
    verify_code: 10,
    code_check: 15,
} as const;

const COUNTERS_TABLE_QUERIES = [
    `CREATE TABLE IF NOT EXISTS user_verify_counters (`
    + ` counter_key TEXT PRIMARY KEY,`
    + ` hits INTEGER NOT NULL DEFAULT 0,`
    + ` expires_at INTEGER NOT NULL`
    + `)`,
    `CREATE INDEX IF NOT EXISTS idx_user_verify_counters_expires_at ON user_verify_counters(expires_at)`,
];

const ensuredDatabases = new WeakSet<object>();

const verifyCodeKvKey = (email: string) => `temp-mail:${email}`;

const nowSeconds = () => Math.floor(Date.now() / 1000);

// Counters live in D1 rather than KV because KV has no atomic increment,
// so concurrent guesses could all read the same attempt count.
const ensureCountersTable = async (c: Context<HonoCustomType>) => {
    if (ensuredDatabases.has(c.env.DB)) return;
    for (const query of COUNTERS_TABLE_QUERIES) {
        await c.env.DB.prepare(query).run();
    }
    ensuredDatabases.add(c.env.DB);
}

const incrementCounter = async (
    c: Context<HonoCustomType>, key: string, ttlSeconds: number
): Promise<number> => {
    await ensureCountersTable(c);
    const now = nowSeconds();
    const hits = await c.env.DB.prepare(
        `INSERT INTO user_verify_counters (counter_key, hits, expires_at) VALUES (?, 1, ?)`
        + ` ON CONFLICT(counter_key) DO UPDATE SET`
        + ` hits = CASE WHEN expires_at <= ? THEN 1 ELSE hits + 1 END,`
        + ` expires_at = CASE WHEN expires_at <= ? THEN excluded.expires_at ELSE expires_at END`
        + ` RETURNING hits`
    ).bind(key, now + ttlSeconds, now, now).first<number>("hits");
    return typeof hits === "number" ? hits : Number.MAX_SAFE_INTEGER;
}

/**
 * Atomically count a request for this email and scope.
 * Returns false once the per-email limit for the current window is exceeded.
 */
export const checkEmailRateLimit = async (
    c: Context<HonoCustomType>, scope: keyof typeof EMAIL_LIMITS, email: string
): Promise<boolean> => {
    const hits = await incrementCounter(
        c, `${scope}|${email.trim().toLowerCase()}`, EMAIL_LIMIT_WINDOW_SECONDS
    );
    return hits <= EMAIL_LIMITS[scope];
}

export const cleanupExpiredCounters = async (c: Context<HonoCustomType>) => {
    await ensureCountersTable(c);
    await c.env.DB.prepare(
        `DELETE FROM user_verify_counters WHERE expires_at <= ?`
    ).bind(nowSeconds()).run();
}

export const generateVerifyCode = (): string => {
    const range = 900000;
    const limit = Math.floor(0x100000000 / range) * range;
    const buffer = new Uint32Array(1);
    do {
        crypto.getRandomValues(buffer);
    } while (buffer[0] >= limit);
    return (100000 + (buffer[0] % range)).toString();
}

const hashVerifyCode = async (
    c: Context<HonoCustomType>, email: string, code: string
): Promise<string> => {
    const encoder = new TextEncoder();
    const key = await crypto.subtle.importKey(
        "raw", encoder.encode(c.env.JWT_SECRET),
        { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
    );
    const signature = await crypto.subtle.sign(
        "HMAC", key, encoder.encode(`user-verify-code\n${email}\n${code}`)
    );
    return Array.from(new Uint8Array(signature))
        .map((byte) => byte.toString(16).padStart(2, '0')).join('');
}

const constantTimeEqual = (a: string, b: string): boolean => {
    if (a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++) {
        diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
    }
    return diff === 0;
}

export const hasPendingVerifyCode = async (
    c: Context<HonoCustomType>, email: string
): Promise<boolean> => {
    return !!(await c.env.KV.get(verifyCodeKvKey(email)));
}

export const saveVerifyCode = async (
    c: Context<HonoCustomType>, email: string, code: string
): Promise<void> => {
    await c.env.KV.put(
        verifyCodeKvKey(email),
        await hashVerifyCode(c, email, code),
        { expirationTtl: VERIFY_CODE_TTL_SECONDS }
    );
}

/**
 * Check a submitted code and consume it on success.
 * Each issued code allows MAX_CODE_ATTEMPTS guesses in total, counted atomically
 * before comparison, after which it is deleted. A matching code can be consumed once.
 */
export const consumeVerifyCode = async (
    c: Context<HonoCustomType>, email: string, code: unknown
): Promise<boolean> => {
    if (typeof code !== "string" && typeof code !== "number") return false;
    const kvKey = verifyCodeKvKey(email);
    const storedHash = await c.env.KV.get(kvKey);
    if (!storedHash) return false;
    // the attempt counter outlives the code so a consumed or exhausted code
    // stays blocked even if a stale KV read still returns it
    const attemptKey = `code_attempt|${storedHash}`;
    const attempts = await incrementCounter(c, attemptKey, VERIFY_CODE_TTL_SECONDS * 2);
    if (attempts > MAX_CODE_ATTEMPTS) {
        await c.env.KV.delete(kvKey);
        return false;
    }
    const submittedHash = await hashVerifyCode(c, email, String(code).trim());
    if (!constantTimeEqual(submittedHash, storedHash)) {
        if (attempts >= MAX_CODE_ATTEMPTS) {
            await c.env.KV.delete(kvKey);
        }
        return false;
    }
    const consumed = await c.env.DB.prepare(
        `UPDATE user_verify_counters SET hits = ?`
        + ` WHERE counter_key = ? AND hits <= ? RETURNING hits`
    ).bind(CONSUMED_HITS, attemptKey, MAX_CODE_ATTEMPTS).first<number>("hits");
    await c.env.KV.delete(kvKey);
    return consumed != null;
}
