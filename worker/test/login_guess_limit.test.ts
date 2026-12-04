/**
 * Password-guess limits for account login and mailbox password login.
 *
 * These tests are the expected behavior. They fail while login accepts an
 * unlimited number of password digests and, on a match, returns a token that
 * can read mail.
 *
 * Run from worker/:
 *   node --import ./test/register-ts.mjs --test ./test/login_guess_limit.test.ts
 *
 * An account or mailbox must stop accepting guesses after at most 5 misses,
 * including when each guess comes from a different IP and no RATE_LIMITER or
 * KV binding is configured. The next attempt, even with the correct digest,
 * must be HTTP 429 and must not return a jwt. When RATE_LIMITER is bound, a
 * denial must reject the attempt with HTTP 429 before a jwt is issued. When
 * KV and RATE_LIMIT_API_DAILY_REQUESTS are set, login counts toward that same
 * per-IP daily limit. When both Turnstile keys are set, login without
 * cf_token must fail the same way registration does.
 */
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import worker from '../src/worker';
import { hashPassword } from '../src/utils';

const INBOX_MARKER = 'INBOX-MARKER';
const PLACEHOLDER_PASSWORD = 'placeholder-password';
const USER_EMAIL = 'known-user@example.com';
const MAILBOX = 'known-box@example.com';
const OTHER_USER_EMAIL = 'other-user@example.com';
const OTHER_MAILBOX = 'other-box@example.com';
const MAX_MISSES_BEFORE_LOCK = 5;
const TOKEN_TTL_SECONDS = 30 * 24 * 60 * 60;

const schemaPath = join(dirname(fileURLToPath(import.meta.url)), '../../db/schema.sql');

type LoginKind = 'user' | 'mailbox';

type EnvOptions = {
    addressPassword?: boolean;
    turnstile?: boolean;
    rateLimiter?: { limit: (input: { key: string }) => Promise<{ success: boolean }> } | null;
    dailyLimit?: string | null;
};

function createD1(db: DatabaseSync) {
    return {
        prepare(query: string) {
            const statement = db.prepare(query);
            let params: unknown[] = [];
            const prepared = {
                bind(...values: unknown[]) {
                    params = values;
                    return prepared;
                },
                async first(colName?: string) {
                    const row = statement.get(...(params as never[])) as Record<string, unknown> | undefined;
                    if (row == null) {
                        return null;
                    }
                    if (typeof colName === 'string') {
                        return row[colName] ?? null;
                    }
                    return row;
                },
                async all() {
                    const results = statement.all(...(params as never[]));
                    return { success: true, meta: {}, results };
                },
                async run() {
                    const info = statement.run(...(params as never[]));
                    return {
                        success: true,
                        meta: { changes: info.changes, last_row_id: info.lastInsertRowid },
                        results: [],
                    };
                },
            };
            return prepared;
        },
        async exec(query: string) {
            db.exec(query);
            return { count: 0, duration: 0 };
        },
    };
}

function createKv() {
    const store = new Map<string, string>();
    return {
        async get(key: string) {
            return store.has(key) ? store.get(key)! : null;
        },
        async put(key: string, value: string) {
            store.set(key, String(value));
        },
    };
}

function createEnv(db: DatabaseSync, options: EnvOptions = {}) {
    const calls: string[] = [];
    const env: Record<string, unknown> = {
        DB: createD1(db),
        JWT_SECRET: 'placeholder-jwt-secret',
        DEFAULT_LANG: 'en',
        ENABLE_ADDRESS_PASSWORD: options.addressPassword ? 'true' : 'false',
    };
    if (options.turnstile) {
        env.CF_TURNSTILE_SITE_KEY = 'placeholder-turnstile-site-key';
        env.CF_TURNSTILE_SECRET_KEY = 'placeholder-turnstile-secret-key';
    }
    if (options.rateLimiter) {
        env.RATE_LIMITER = {
            async limit(input: { key: string }) {
                calls.push(input.key);
                return options.rateLimiter!.limit(input);
            },
        };
    }
    if (options.dailyLimit != null) {
        env.KV = createKv();
        env.RATE_LIMIT_API_DAILY_REQUESTS = options.dailyLimit;
    }
    return { env, calls };
}

function openDb() {
    const db = new DatabaseSync(':memory:');
    db.exec(readFileSync(schemaPath, 'utf8'));
    return db;
}

async function seedUser(db: DatabaseSync, email: string, digest: string) {
    const addressName = `box-for-${email}`;
    db.prepare('INSERT INTO users (user_email, password, user_info) VALUES (?, ?, ?)').run(email, digest, '{}');
    const userId = Number(db.prepare('SELECT id FROM users WHERE user_email = ?').get(email)!.id);
    db.prepare('INSERT INTO address (name) VALUES (?)').run(addressName);
    const addressId = Number(db.prepare('SELECT id FROM address WHERE name = ?').get(addressName)!.id);
    db.prepare('INSERT INTO users_address (user_id, address_id) VALUES (?, ?)').run(userId, addressId);
    db.prepare(
        'INSERT INTO raw_mails (source, address, raw, message_id) VALUES (?, ?, ?, ?)'
    ).run('sender@example.com', addressName, INBOX_MARKER, `msg-${email}`);
    return { userId, addressId, addressName };
}

async function seedMailbox(db: DatabaseSync, name: string, digest: string) {
    db.prepare('INSERT INTO address (name, password) VALUES (?, ?)').run(name, digest);
    db.prepare(
        'INSERT INTO raw_mails (source, address, raw, message_id) VALUES (?, ?, ?, ?)'
    ).run('sender@example.com', name, INBOX_MARKER, `msg-${name}`);
}

function requestUrl(kind: LoginKind) {
    return kind === 'user' ? 'http://unit.test/user_api/login' : 'http://unit.test/api/address_login';
}

async function postLogin(
    env: Record<string, unknown>,
    kind: LoginKind,
    email: string,
    digest: string,
    ip: string,
    extra: Record<string, unknown> = {},
) {
    const response = await worker.fetch(new Request(requestUrl(kind), {
        method: 'POST',
        headers: {
            'content-type': 'application/json',
            'cf-connecting-ip': ip,
        },
        body: JSON.stringify({ email, password: digest, ...extra }),
    }), env);
    const text = await response.text();
    let hasJwt = false;
    let jwt = '';
    try {
        const parsed = JSON.parse(text) as { jwt?: unknown };
        if (typeof parsed.jwt === 'string' && parsed.jwt.length > 0) {
            hasJwt = true;
            jwt = parsed.jwt;
        }
    } catch {
        hasJwt = false;
    }
    return { status: response.status, hasJwt, jwt, text };
}

async function inboxReadable(env: Record<string, unknown>, kind: LoginKind, jwt: string) {
    if (!jwt) {
        return false;
    }
    const headers: Record<string, string> = {};
    let url = '';
    if (kind === 'user') {
        url = 'http://unit.test/user_api/mails?limit=10&offset=0';
        headers['x-user-token'] = jwt;
    } else {
        url = 'http://unit.test/api/mails?limit=10&offset=0';
        headers.authorization = `Bearer ${jwt}`;
    }
    const response = await worker.fetch(new Request(url, { headers }), env);
    const text = await response.text();
    return response.status === 200 && text.includes(INBOX_MARKER);
}

function tokenLifetimeSeconds(jwt: string) {
    const payload = JSON.parse(Buffer.from(jwt.split('.')[1], 'base64url').toString('utf8')) as {
        exp?: number;
        iat?: number;
    };
    if (typeof payload.exp !== 'number' || typeof payload.iat !== 'number') {
        return null;
    }
    return payload.exp - payload.iat;
}

async function digestOf(value: string) {
    return hashPassword(value);
}

test('a correct user digest returns a token that can read bound mail', async () => {
    const digest = await digestOf(PLACEHOLDER_PASSWORD);
    const db = openDb();
    await seedUser(db, USER_EMAIL, digest);
    const { env } = createEnv(db);
    const login = await postLogin(env, 'user', USER_EMAIL, digest, '203.0.113.10');
    assert.equal(login.status, 200);
    assert.equal(login.hasJwt, true);
    assert.equal(tokenLifetimeSeconds(login.jwt), TOKEN_TTL_SECONDS);
    assert.equal(await inboxReadable(env, 'user', login.jwt), true);
});

test('a correct mailbox digest returns a token that can read that inbox', async () => {
    const digest = await digestOf(PLACEHOLDER_PASSWORD);
    const db = openDb();
    await seedMailbox(db, MAILBOX, digest);
    const { env } = createEnv(db, { addressPassword: true });
    const login = await postLogin(env, 'mailbox', MAILBOX, digest, '203.0.113.10');
    assert.equal(login.status, 200);
    assert.equal(login.hasJwt, true);
    assert.equal(await inboxReadable(env, 'mailbox', login.jwt), true);
});

async function assertGuessesLockAccount(kind: LoginKind, email: string) {
    const digest = await digestOf(PLACEHOLDER_PASSWORD);
    const db = openDb();
    if (kind === 'user') {
        await seedUser(db, email, digest);
    } else {
        await seedMailbox(db, email, digest);
    }
    const { env } = createEnv(db, { addressPassword: true });
    for (let attempt = 0; attempt < MAX_MISSES_BEFORE_LOCK; attempt++) {
        const wrong = await digestOf(`placeholder-guess-${attempt}`);
        await postLogin(env, kind, email, wrong, `203.0.113.${attempt + 1}`);
    }
    const correct = await postLogin(env, kind, email, digest, '198.51.100.20');
    const readable = await inboxReadable(env, kind, correct.jwt);
    assert.equal(
        correct.status,
        429,
        `status=${correct.status} hasJwt=${correct.hasJwt} inboxReadable=${readable}`,
    );
    assert.equal(correct.hasJwt, false);
    assert.equal(readable, false);

    const again = await postLogin(env, kind, email, digest, '198.51.100.21');
    assert.equal(again.status, 429);
    assert.equal(again.hasJwt, false);
}

test('user login locks the account after repeated misses from rotating addresses', async () => {
    await assertGuessesLockAccount('user', USER_EMAIL);
});

test('mailbox password login locks the mailbox after repeated misses from rotating addresses', async () => {
    await assertGuessesLockAccount('mailbox', MAILBOX);
});

test('misses against one user do not lock a different user', async () => {
    const digest = await digestOf(PLACEHOLDER_PASSWORD);
    const db = openDb();
    await seedUser(db, USER_EMAIL, digest);
    await seedUser(db, OTHER_USER_EMAIL, digest);
    const { env } = createEnv(db);
    for (let attempt = 0; attempt < MAX_MISSES_BEFORE_LOCK; attempt++) {
        const wrong = await digestOf(`placeholder-guess-${attempt}`);
        await postLogin(env, 'user', USER_EMAIL, wrong, `203.0.113.${attempt + 1}`);
    }
    const other = await postLogin(env, 'user', OTHER_USER_EMAIL, digest, '198.51.100.30');
    assert.equal(other.status, 200);
    assert.equal(other.hasJwt, true);
    assert.equal(await inboxReadable(env, 'user', other.jwt), true);
});

test('misses against one mailbox do not lock a different mailbox', async () => {
    const digest = await digestOf(PLACEHOLDER_PASSWORD);
    const db = openDb();
    await seedMailbox(db, MAILBOX, digest);
    await seedMailbox(db, OTHER_MAILBOX, digest);
    const { env } = createEnv(db, { addressPassword: true });
    for (let attempt = 0; attempt < MAX_MISSES_BEFORE_LOCK; attempt++) {
        const wrong = await digestOf(`placeholder-guess-${attempt}`);
        await postLogin(env, 'mailbox', MAILBOX, wrong, `203.0.113.${attempt + 1}`);
    }
    const other = await postLogin(env, 'mailbox', OTHER_MAILBOX, digest, '198.51.100.31');
    assert.equal(other.status, 200);
    assert.equal(other.hasJwt, true);
    assert.equal(await inboxReadable(env, 'mailbox', other.jwt), true);
});

async function assertLimiterDenialBlocksCorrectDigest(kind: LoginKind, email: string) {
    const digest = await digestOf(PLACEHOLDER_PASSWORD);
    const db = openDb();
    if (kind === 'user') {
        await seedUser(db, email, digest);
    } else {
        await seedMailbox(db, email, digest);
    }
    const ip = '203.0.113.40';
    const { env, calls } = createEnv(db, {
        addressPassword: true,
        rateLimiter: {
            async limit() {
                return { success: false };
            },
        },
    });
    const login = await postLogin(env, kind, email, digest, ip);
    const readable = await inboxReadable(env, kind, login.jwt);
    const consultedLimiter = calls.some((key) => key.includes(ip));
    assert.equal(
        login.status === 429 && consultedLimiter,
        true,
        `status=${login.status} hasJwt=${login.hasJwt} inboxReadable=${readable} consultedLimiter=${consultedLimiter}`,
    );
    assert.equal(login.hasJwt, false);
    assert.equal(readable, false);
}

test('user login honors a per-IP rate limiter denial', async () => {
    await assertLimiterDenialBlocksCorrectDigest('user', USER_EMAIL);
});

test('mailbox password login honors a per-IP rate limiter denial', async () => {
    await assertLimiterDenialBlocksCorrectDigest('mailbox', MAILBOX);
});

async function assertDailyLimitApplies(kind: LoginKind, email: string) {
    const digest = await digestOf(PLACEHOLDER_PASSWORD);
    const db = openDb();
    if (kind === 'user') {
        await seedUser(db, email, digest);
    } else {
        await seedMailbox(db, email, digest);
    }
    const { env } = createEnv(db, { addressPassword: true, dailyLimit: '2' });
    const ip = '203.0.113.60';
    const first = await postLogin(env, kind, email, await digestOf('placeholder-guess-0'), ip);
    const second = await postLogin(env, kind, email, await digestOf('placeholder-guess-1'), ip);
    const third = await postLogin(env, kind, email, digest, ip);
    const readable = await inboxReadable(env, kind, third.jwt);
    assert.notEqual(first.status, 429);
    assert.notEqual(second.status, 429);
    assert.equal(
        third.status,
        429,
        `status=${third.status} hasJwt=${third.hasJwt} inboxReadable=${readable}`,
    );
    assert.equal(third.hasJwt, false);
    assert.equal(readable, false);
}

test('user login counts toward the per-IP daily request limit', async () => {
    await assertDailyLimitApplies('user', USER_EMAIL);
});

test('mailbox password login counts toward the per-IP daily request limit', async () => {
    await assertDailyLimitApplies('mailbox', MAILBOX);
});

async function assertCaptchaRequired(kind: LoginKind, email: string) {
    const digest = await digestOf(PLACEHOLDER_PASSWORD);
    const db = openDb();
    if (kind === 'user') {
        await seedUser(db, email, digest);
    } else {
        await seedMailbox(db, email, digest);
    }
    const { env } = createEnv(db, { addressPassword: true, turnstile: true });
    const login = await postLogin(env, kind, email, digest, '203.0.113.70');
    const readable = await inboxReadable(env, kind, login.jwt);
    const captchaRejected = login.status === 500 && login.text === 'Human verification check failed';
    assert.equal(
        captchaRejected,
        true,
        `status=${login.status} hasJwt=${login.hasJwt} inboxReadable=${readable}`,
    );
    assert.equal(login.hasJwt, false);
    assert.equal(readable, false);
}

test('user login requires turnstile when it is configured', async () => {
    await assertCaptchaRequired('user', USER_EMAIL);
});

test('mailbox password login requires turnstile when it is configured', async () => {
    await assertCaptchaRequired('mailbox', MAILBOX);
});
