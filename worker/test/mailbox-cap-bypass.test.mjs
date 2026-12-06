/**
 * Spec for the mailbox-cap check on user accounts.
 *
 * These tests fail while the cap is applied in a separate statement from the
 * insert. They pass once every bind and every transfer enforces the cap in
 * the same database transaction as the write, so a second read of the count
 * between the check and the insert cannot sneak another row in.
 *
 * The database stand-in runs the SQL the worker sends on SQLite. Each
 * prepare().first()/run()/all() commits on its own and then yields, which is
 * how D1 ships: one statement is one request and one transaction, and batch()
 * or exec() is the call that sends several statements in a single transaction.
 * withSession() does not change that; it only pins a replica bookmark.
 *
 * setConcurrency(n) holds each separate read of users_address until n
 * concurrent reads have already run. A later check that reads the count again
 * in its own statement still sees the old count and still inserts. A check
 * that is part of the insert statement, or of one batch()/exec() transaction,
 * is not held open and cannot overshoot the cap.
 */
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { Jwt } from 'hono/utils/jwt';
import worker from '../src/worker.ts';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const SCHEMA = readFileSync(path.join(HERE, '../../db/schema.sql'), 'utf8');
const JWT_SECRET = 'test-jwt-secret';
const DOMAIN = 'example.test';
const PASSWORD = 'placeholder-password';

function createD1(sqlite) {
    const gate = { concurrency: 0, waiters: [] };

    const readsAddressCount = (sql) => (
        /users_address/i.test(sql)
        && !/^\s*(insert|update|delete|replace|begin|commit|rollback)\b/i.test(sql)
    );

    const waitForCohort = async (sql) => {
        const need = gate.concurrency;
        if (need < 2 || !readsAddressCount(sql)) return;
        await new Promise((resolve, reject) => {
            const timer = setTimeout(() => {
                reject(new Error(
                    `mailbox cap barrier timed out with ${gate.waiters.length}/${need} readers`
                ));
            }, 3000);
            gate.waiters.push(() => {
                clearTimeout(timer);
                resolve();
            });
            if (gate.waiters.length >= need) {
                const ready = gate.waiters.splice(0, need);
                queueMicrotask(() => {
                    for (const release of ready) release();
                });
            }
        });
    };

    const meta = (changes, lastRowId) => ({
        duration: 0,
        size_after: 0,
        rows_read: 0,
        rows_written: changes,
        last_row_id: Number(lastRowId) || 0,
        changed_db: changes > 0,
        changes,
    });

    const changesSince = (before) => {
        const after = sqlite.prepare('SELECT total_changes() AS c').get().c;
        const last = sqlite.prepare('SELECT last_insert_rowid() AS id').get().id;
        return meta(Number(after) - Number(before), last);
    };

    const runStatement = (sql, params) => {
        const before = sqlite.prepare('SELECT total_changes() AS c').get().c;
        const stmt = sqlite.prepare(sql);
        let rows = [];
        try {
            rows = params.length > 0 ? stmt.all(...params) : stmt.all();
        } catch (error) {
            const message = error instanceof Error ? error.message : String(error);
            if (message.includes('UNIQUE')) {
                throw new Error(message);
            }
            throw error;
        }
        return { rows, meta: changesSince(before) };
    };

    class Statement {
        constructor(sql, params = []) {
            this.sql = sql;
            this.params = params;
        }

        bind(...params) {
            return new Statement(this.sql, params);
        }

        async first(colName) {
            const { rows } = runStatement(this.sql, this.params);
            await waitForCohort(this.sql);
            await Promise.resolve();
            if (rows.length === 0) return null;
            const row = rows[0];
            if (colName !== undefined) {
                if (row[colName] === undefined) {
                    throw new Error(`D1_COLUMN_NOTFOUND: Column not found (${colName})`);
                }
                return row[colName];
            }
            return row;
        }

        async run() {
            const { rows, meta: statementMeta } = runStatement(this.sql, this.params);
            await waitForCohort(this.sql);
            await Promise.resolve();
            return { success: true, results: rows, meta: statementMeta };
        }

        async all() {
            const { rows, meta: statementMeta } = runStatement(this.sql, this.params);
            await waitForCohort(this.sql);
            await Promise.resolve();
            return { success: true, results: rows, meta: statementMeta };
        }

        async raw() {
            const { rows } = runStatement(this.sql, this.params);
            await waitForCohort(this.sql);
            await Promise.resolve();
            return rows.map((row) => Object.values(row));
        }
    }

    const executeAtomic = (statements) => {
        const runnable = statements.filter((statement) => {
            const sql = statement.sql.replace(/^\s+--.*$/gm, '').trim();
            return sql.length > 0;
        });
        if (runnable.length === 0) {
            throw new Error('No SQL statements detected.');
        }
        sqlite.exec('BEGIN IMMEDIATE');
        try {
            const results = runnable.map((statement) => {
                const { rows, meta: statementMeta } = runStatement(statement.sql, statement.params);
                return { success: true, results: rows, meta: statementMeta };
            });
            sqlite.exec('COMMIT');
            return results;
        } catch (error) {
            sqlite.exec('ROLLBACK');
            throw error;
        }
    };

    const db = {
        prepare(sql) {
            return new Statement(sql, []);
        },
        async batch(statements) {
            const results = executeAtomic(statements);
            await Promise.resolve();
            return results;
        },
        async exec(query) {
            const lines = String(query).trim().split('\n').map((line) => ({
                sql: line,
                params: [],
            }));
            const results = executeAtomic(lines);
            await Promise.resolve();
            return { count: results.length, duration: 0 };
        },
        withSession() {
            return db;
        },
        setConcurrency(concurrency) {
            gate.concurrency = concurrency;
            gate.waiters = [];
        },
    };
    return db;
}

function createHarness(extraEnv = {}) {
    const sqlite = new DatabaseSync(':memory:');
    sqlite.exec(SCHEMA);
    const env = {
        DB: createD1(sqlite),
        JWT_SECRET,
        DOMAINS: [DOMAIN],
        DEFAULT_DOMAINS: [DOMAIN],
        ENABLE_USER_CREATE_EMAIL: 'true',
        BLACK_LIST: '',
        ...extraEnv,
    };
    const ctx = {
        waitUntil() {},
        passThroughOnException() {},
    };
    return { sqlite, env, ctx };
}

async function request(env, ctx, method, pathname, { token, accessToken, addressJwt, body } = {}) {
    const headers = new Headers();
    if (body !== undefined) headers.set('content-type', 'application/json');
    if (token) headers.set('x-user-token', token);
    if (accessToken) headers.set('x-user-access-token', accessToken);
    if (addressJwt) headers.set('authorization', `Bearer ${addressJwt}`);
    const response = await worker.fetch(new Request(`http://localhost${pathname}`, {
        method,
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
    }), env, ctx);
    const text = await response.text();
    let json = null;
    try {
        json = JSON.parse(text);
    } catch {
        json = null;
    }
    return { status: response.status, text, json };
}

async function registerAndLogin(env, ctx, email) {
    const registered = await request(env, ctx, 'POST', '/user_api/register', {
        body: { email, password: PASSWORD },
    });
    assert.equal(registered.status, 200, `register ${email}: ${registered.text}`);
    const loggedIn = await request(env, ctx, 'POST', '/user_api/login', {
        body: { email, password: PASSWORD },
    });
    assert.equal(loggedIn.status, 200, `login ${email}: ${loggedIn.text}`);
    assert.equal(typeof loggedIn.json?.jwt, 'string');
    return loggedIn.json.jwt;
}

async function createMailbox(env, ctx, token, name) {
    const created = await request(env, ctx, 'POST', '/api/new_address', {
        token,
        body: { name, domain: DOMAIN },
    });
    assert.equal(created.status, 200, `new_address ${name}: ${created.text}`);
    assert.equal(typeof created.json?.jwt, 'string');
    const payload = await Jwt.verify(created.json.jwt, JWT_SECRET, 'HS256');
    return {
        name: created.json.address,
        jwt: created.json.jwt,
        addressId: payload.address_id,
    };
}

function saveSetting(sqlite, key, value) {
    sqlite.prepare(
        `INSERT INTO settings (key, value) VALUES (?, ?)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value`
    ).run(key, JSON.stringify(value));
}

function ownedAddressNames(sqlite, userId) {
    return sqlite.prepare(
        `SELECT a.name AS name, a.id AS id
         FROM address a
         JOIN users_address ua ON ua.address_id = a.id
         WHERE ua.user_id = ?
         ORDER BY a.name`
    ).all(userId);
}

function userIdByEmail(sqlite, email) {
    return sqlite.prepare('SELECT id FROM users WHERE user_email = ?').get(email).id;
}

async function signAccessToken(email, userId, role) {
    return Jwt.sign({
        user_email: email,
        user_id: userId,
        user_role: role,
        iat: Math.floor(Date.now() / 1000),
        exp: Math.floor(Date.now() / 1000) + 3600,
    }, JWT_SECRET, 'HS256');
}

async function deliverMail(env, ctx, address, messageId) {
    let rejected = null;
    const raw = [
        `From: sender@example.com`,
        `To: ${address}`,
        `Subject: hello`,
        `Message-ID: ${messageId}`,
        ``,
        `hello`,
    ].join('\r\n');
    await worker.email({
        from: 'sender@example.com',
        to: address,
        raw,
        rawSize: raw.length,
        headers: new Headers([['Message-ID', messageId]]),
        setReject(reason) { rejected = reason; },
        async forward() {},
        async reply() {},
    }, env, ctx);
    assert.equal(rejected, null, `mail to ${address} was rejected: ${rejected}`);
}

test('parallel binds exceed the default cap of five and those addresses keep receiving mail', async () => {
    const { sqlite, env, ctx } = createHarness();
    saveSetting(sqlite, 'user_settings', { enable: true });
    const email = 'owner@example.test';
    const token = await registerAndLogin(env, ctx, email);
    const userId = userIdByEmail(sqlite, email);
    const mailboxes = [];
    for (let i = 0; i < 6; i++) {
        mailboxes.push(await createMailbox(env, ctx, token, `box${i}`));
    }

    env.DB.setConcurrency(mailboxes.length);
    await Promise.all(mailboxes.map((mailbox) => request(
        env, ctx, 'POST', '/user_api/bind_address',
        { token, addressJwt: mailbox.jwt },
    )));
    env.DB.setConcurrency(0);

    const owned = ownedAddressNames(sqlite, userId);
    if (owned.length > 5) {
        for (const address of owned) {
            await deliverMail(env, ctx, address.name, `<${address.name}>`);
        }
        sqlite.prepare(`UPDATE address SET created_at = datetime('now', '-2 day')`).run();
        saveSetting(sqlite, 'auto_cleanup', {
            enableUnboundAddressAutoCleanup: true,
            cleanUnboundAddressDays: 0,
        });
        await worker.scheduled({
            cron: '0 0 * * *',
            scheduledTime: Date.now(),
            type: 'scheduled',
        }, env, ctx);
        const stillOwned = ownedAddressNames(sqlite, userId);
        const stored = sqlite.prepare(
            'SELECT COUNT(*) AS count FROM raw_mails'
        ).get().count;
        assert.fail(
            `account owns ${stillOwned.length} addresses after unbound-address cleanup`
            + ` (cap is 5) and stored mail for ${stored} of them`
        );
    }
    assert.equal(owned.length, 5);

    for (const address of owned) {
        await deliverMail(env, ctx, address.name, `<${address.name}>`);
    }
    sqlite.prepare(`UPDATE address SET created_at = datetime('now', '-2 day')`).run();
    saveSetting(sqlite, 'auto_cleanup', {
        enableUnboundAddressAutoCleanup: true,
        cleanUnboundAddressDays: 0,
    });
    await worker.scheduled({
        cron: '0 0 * * *',
        scheduledTime: Date.now(),
        type: 'scheduled',
    }, env, ctx);

    const afterCleanup = ownedAddressNames(sqlite, userId);
    assert.deepEqual(afterCleanup.map((row) => row.name), owned.map((row) => row.name));
    for (const address of afterCleanup) {
        const stored = sqlite.prepare(
            'SELECT COUNT(*) AS count FROM raw_mails WHERE address = ?'
        ).get(address.name);
        assert.equal(Number(stored.count), 1, `${address.name} did not keep its mail`);
    }
    const leftover = sqlite.prepare('SELECT name FROM address').all().map((row) => row.name);
    assert.deepEqual(leftover.sort(), afterCleanup.map((row) => row.name).sort());
});

test('parallel binds exceed an explicit cap', async () => {
    const { sqlite, env, ctx } = createHarness();
    saveSetting(sqlite, 'user_settings', { enable: true, maxAddressCount: 2 });
    const email = 'capped@example.test';
    const token = await registerAndLogin(env, ctx, email);
    const userId = userIdByEmail(sqlite, email);
    const mailboxes = [];
    for (let i = 0; i < 4; i++) {
        mailboxes.push(await createMailbox(env, ctx, token, `cap${i}`));
    }

    env.DB.setConcurrency(mailboxes.length);
    await Promise.all(mailboxes.map((mailbox) => request(
        env, ctx, 'POST', '/user_api/bind_address',
        { token, addressJwt: mailbox.jwt },
    )));
    env.DB.setConcurrency(0);

    assert.equal(ownedAddressNames(sqlite, userId).length, 2);
});

test('parallel binds exceed a role cap that is lower than the global cap', async () => {
    const { sqlite, env, ctx } = createHarness({
        USER_ROLES: [{ role: 'limited', domains: [DOMAIN], prefix: '' }],
    });
    saveSetting(sqlite, 'user_settings', { enable: true, maxAddressCount: 5 });
    saveSetting(sqlite, 'role_address_config', {
        limited: { maxAddressCount: 1 },
    });
    const email = 'limited@example.test';
    const token = await registerAndLogin(env, ctx, email);
    const userId = userIdByEmail(sqlite, email);
    sqlite.prepare(
        'INSERT INTO user_roles (user_id, role_text) VALUES (?, ?)'
    ).run(userId, 'limited');
    const accessToken = await signAccessToken(email, userId, 'limited');
    const mailboxes = [];
    for (let i = 0; i < 3; i++) {
        mailboxes.push(await createMailbox(env, ctx, token, `role${i}`));
    }

    env.DB.setConcurrency(mailboxes.length);
    await Promise.all(mailboxes.map((mailbox) => request(
        env, ctx, 'POST', '/user_api/bind_address',
        { token, accessToken, addressJwt: mailbox.jwt },
    )));
    env.DB.setConcurrency(0);

    assert.equal(ownedAddressNames(sqlite, userId).length, 1);
});

test('a bind after the cap is reached is rejected and does not insert', async () => {
    const { sqlite, env, ctx } = createHarness();
    saveSetting(sqlite, 'user_settings', { enable: true, maxAddressCount: 1 });
    const email = 'serial@example.test';
    const token = await registerAndLogin(env, ctx, email);
    const userId = userIdByEmail(sqlite, email);
    const first = await createMailbox(env, ctx, token, 'first');
    const second = await createMailbox(env, ctx, token, 'second');

    const allowed = await request(env, ctx, 'POST', '/user_api/bind_address', {
        token, addressJwt: first.jwt,
    });
    assert.equal(allowed.status, 200, allowed.text);
    const rejected = await request(env, ctx, 'POST', '/user_api/bind_address', {
        token, addressJwt: second.jwt,
    });
    assert.equal(rejected.status, 400);
    assert.match(rejected.text, /Max address count reached/);
    assert.deepEqual(
        ownedAddressNames(sqlite, userId).map((row) => row.name),
        [first.name],
    );
    const unbound = sqlite.prepare('SELECT id FROM address WHERE name = ?').get(second.name);
    assert.equal(
        sqlite.prepare('SELECT COUNT(*) AS count FROM users_address WHERE address_id = ?')
            .get(unbound.id).count,
        0,
    );
});

async function openAccountWithMailbox(env, ctx, sqlite, email, name) {
    const token = await registerAndLogin(env, ctx, email);
    const userId = userIdByEmail(sqlite, email);
    const mailbox = await createMailbox(env, ctx, token, name);
    const bound = await request(env, ctx, 'POST', '/user_api/bind_address', {
        token, addressJwt: mailbox.jwt,
    });
    assert.equal(bound.status, 200, bound.text);
    const addressId = sqlite.prepare('SELECT id FROM address WHERE name = ?').get(mailbox.name).id;
    return { email, token, userId, addressId, name: mailbox.name };
}

function assertTransferCap(sqlite, sources, targetUserId, cap) {
    const moved = [];
    for (const source of sources) {
        const address = sqlite.prepare(
            'SELECT id FROM address WHERE name = ?'
        ).get(source.name);
        assert.ok(address, `${source.name} was deleted`);
        const owner = sqlite.prepare(
            'SELECT user_id FROM users_address WHERE address_id = ?'
        ).get(address.id);
        assert.ok(owner, `${source.name} is no longer linked to an account`);
        if (owner.user_id === targetUserId) {
            moved.push(source.name);
            continue;
        }
        assert.equal(owner.user_id, source.userId);
        assert.equal(address.id, source.addressId);
    }
    assert.equal(moved.length, cap, `target owns ${moved.length}, cap is ${cap}`);
    assert.equal(ownedAddressNames(sqlite, targetUserId).length, cap);
}

test('parallel transfers exceed the target account cap', async () => {
    const { sqlite, env, ctx } = createHarness();
    saveSetting(sqlite, 'user_settings', { enable: true, maxAddressCount: 1 });
    const targetEmail = 'target@example.test';
    const targetToken = await registerAndLogin(env, ctx, targetEmail);
    assert.equal(typeof targetToken, 'string');
    const targetUserId = userIdByEmail(sqlite, targetEmail);
    const sources = [];
    for (let i = 0; i < 2; i++) {
        sources.push(await openAccountWithMailbox(
            env, ctx, sqlite, `source${i}@example.test`, `xfer${i}`,
        ));
    }

    env.DB.setConcurrency(sources.length);
    await Promise.all(sources.map((source) => request(
        env, ctx, 'POST', '/user_api/transfer_address',
        {
            token: source.token,
            body: { address_id: source.addressId, target_user_email: targetEmail },
        },
    )));
    env.DB.setConcurrency(0);

    assertTransferCap(sqlite, sources, targetUserId, 1);
});

test('parallel transfers exceed a role cap on the target account', async () => {
    const { sqlite, env, ctx } = createHarness({
        USER_ROLES: [{ role: 'limited', domains: [DOMAIN], prefix: '' }],
    });
    saveSetting(sqlite, 'user_settings', { enable: true, maxAddressCount: 5 });
    saveSetting(sqlite, 'role_address_config', {
        limited: { maxAddressCount: 1 },
    });
    const targetEmail = 'role-target@example.test';
    await registerAndLogin(env, ctx, targetEmail);
    const targetUserId = userIdByEmail(sqlite, targetEmail);
    sqlite.prepare(
        'INSERT INTO user_roles (user_id, role_text) VALUES (?, ?)'
    ).run(targetUserId, 'limited');
    const sources = [];
    for (let i = 0; i < 2; i++) {
        sources.push(await openAccountWithMailbox(
            env, ctx, sqlite, `role-source${i}@example.test`, `rolefer${i}`,
        ));
    }

    env.DB.setConcurrency(sources.length);
    await Promise.all(sources.map((source) => request(
        env, ctx, 'POST', '/user_api/transfer_address',
        {
            token: source.token,
            body: { address_id: source.addressId, target_user_email: targetEmail },
        },
    )));
    env.DB.setConcurrency(0);

    assertTransferCap(sqlite, sources, targetUserId, 1);
});

test('a transfer to an account already at the cap keeps the source address', async () => {
    const { sqlite, env, ctx } = createHarness();
    saveSetting(sqlite, 'user_settings', { enable: true, maxAddressCount: 1 });
    const target = await openAccountWithMailbox(
        env, ctx, sqlite, 'full-target@example.test', 'held',
    );
    const source = await openAccountWithMailbox(
        env, ctx, sqlite, 'full-source@example.test', 'movable',
    );

    const rejected = await request(env, ctx, 'POST', '/user_api/transfer_address', {
        token: source.token,
        body: { address_id: source.addressId, target_user_email: target.email },
    });
    assert.equal(rejected.status, 400);
    assert.match(rejected.text, /Target User Max address count reached/);
    const address = sqlite.prepare('SELECT id FROM address WHERE name = ?').get(source.name);
    assert.equal(address.id, source.addressId);
    const owner = sqlite.prepare(
        'SELECT user_id FROM users_address WHERE address_id = ?'
    ).get(address.id);
    assert.equal(owner.user_id, source.userId);
    assert.equal(ownedAddressNames(sqlite, target.userId).length, 1);
});
