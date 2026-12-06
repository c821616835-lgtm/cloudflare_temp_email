/**
 * Spec for the private-site access password and the admin password.
 *
 * Both are shared secrets checked with an exact list membership test and no
 * failure counter. These tests call the worker's fetch handler. They fail
 * while a client can keep guessing, and they pass once five failed checks
 * from the same client address lock that address out.
 *
 * Lockout rules the fix must meet:
 * - A failed check is a request that presents x-custom-auth (site) or
 *   x-admin-auth (admin) and that value is not in the configured list.
 * - Count failures per client address. The client address is the
 *   cf-connecting-ip header. X-Forwarded-For is caller-controlled and must
 *   not reset or split the counter. Requests that omit cf-connecting-ip share
 *   one bucket of their own.
 * - Site-password failures are one counter, shared by /open_api/settings and
 *   every /api/* route. Admin-password failures are a separate counter on
 *   /admin/*.
 * - After 5 failures, the next request from that client is rejected with
 *   HTTP 429 even when it presents the configured password, a mailbox
 *   bearer token, or both. The rejected request must not create an address,
 *   return mailbox contents, reveal that the password matched, or issue a
 *   mailbox token.
 * - A different client address is unaffected. The first request from a new
 *   address that presents the configured password is still allowed.
 * - The existing RATE_LIMITER binding is not an attempt counter. These tests
 *   leave it unset (the template default) and, in one case, set it to a
 *   limiter that allows every call. Lockout is still required.
 *
 * Run from worker/:
 *   pnpm install --frozen-lockfile
 *   node --test tests/access_password_lockout.test.mjs
 */

import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { readFileSync, realpathSync } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
const here = path.dirname(fileURLToPath(import.meta.url));
const workerDir = path.resolve(here, '..');
const repoDir = path.resolve(workerDir, '..');

const SITE_PASSWORD = 'site-access-password-placeholder';
const ADMIN_PASSWORD = 'admin-access-password-placeholder';
const ADDRESS_PASSWORD = 'address-password-placeholder';
const JWT_SECRET = 'jwt-secret-placeholder';
const MAIL_MARKER = 'mailbox-body-marker';
const HELD_ADDRESS = 'held@example.test';
const FAILURES_BEFORE_LOCKOUT = 5;
const PRIVATE_SITE_MSG = 'You have enabled the private site password, please provide the password';
const ADMIN_PASSWORD_MSG = 'You need to provide the admin password to access this page';

let workerModule;
let nextOctet = 1;

function nextIp() {
    const octet = nextOctet++;
    if (octet > 250) {
        throw new Error('exhausted test client addresses');
    }
    return `203.0.113.${octet}`;
}

function createD1(db) {
    return {
        prepare(sql) {
            const statement = db.prepare(sql);
            let params = [];
            const api = {
                bind(...values) {
                    params = values;
                    return api;
                },
                async run() {
                    statement.run(...params);
                    return { success: true, meta: {}, results: [] };
                },
                async first(column) {
                    const row = statement.get(...params);
                    if (!row) {
                        return null;
                    }
                    if (column === undefined) {
                        return row;
                    }
                    return row[column];
                },
                async all() {
                    return { success: true, results: statement.all(...params) };
                },
            };
            return api;
        },
    };
}

function createEnv(db, extra = {}) {
    return {
        DB: createD1(db),
        JWT_SECRET,
        PASSWORDS: [SITE_PASSWORD],
        ADMIN_PASSWORDS: [ADMIN_PASSWORD],
        DEFAULT_DOMAINS: ['example.test'],
        DOMAINS: ['example.test'],
        ENABLE_USER_CREATE_EMAIL: true,
        ENABLE_ADDRESS_PASSWORD: true,
        PREFIX: '',
        ...extra,
    };
}

function openDatabase() {
    const db = new DatabaseSync(':memory:');
    const schema = readFileSync(path.join(repoDir, 'db/schema.sql'), 'utf8');
    db.exec(schema);
    db.prepare(
        'INSERT INTO address (name, password) VALUES (?, ?)'
    ).run(HELD_ADDRESS, ADDRESS_PASSWORD);
    db.prepare(
        'INSERT INTO raw_mails (message_id, source, address, raw) VALUES (?, ?, ?, ?)'
    ).run('marker-1', 'sender@example.test', HELD_ADDRESS, MAIL_MARKER);
    return db;
}

function addressExists(db, name) {
    const row = db.prepare('SELECT COUNT(*) AS count FROM address WHERE name = ?').get(name);
    return Number(row.count) > 0;
}

async function bundleWorker() {
    const wranglerPkg = realpathSync(path.join(workerDir, 'node_modules/wrangler/package.json'));
    const esbuildPkg = createRequire(wranglerPkg).resolve('esbuild/package.json');
    const esbuild = path.join(path.dirname(esbuildPkg), 'bin/esbuild');
    const outDir = await mkdtemp(path.join(tmpdir(), 'access-password-lockout-'));
    const outfile = path.join(outDir, 'worker.cjs');
    await execFileAsync(esbuild, [
        path.join(workerDir, 'src/worker.ts'),
        '--bundle',
        '--format=cjs',
        '--platform=node',
        `--outfile=${outfile}`,
        `--alias:cloudflare:sockets=${path.join(here, 'stubs/cloudflare_sockets.cjs')}`,
        `--alias:cloudflare:email=${path.join(here, 'stubs/cloudflare_email.cjs')}`,
    ]);
    const loaded = createRequire(import.meta.url)(outfile);
    return { worker: loaded.default ?? loaded, outDir };
}

async function call(env, {
    method = 'GET',
    pathname,
    ip,
    forwardedFor,
    sitePassword,
    adminPassword,
    bearer,
    body,
}) {
    const headers = new Headers({ 'x-lang': 'en' });
    if (ip) {
        headers.set('cf-connecting-ip', ip);
    }
    if (forwardedFor) {
        headers.set('x-forwarded-for', forwardedFor);
    }
    if (sitePassword !== undefined) {
        headers.set('x-custom-auth', sitePassword);
    }
    if (adminPassword !== undefined) {
        headers.set('x-admin-auth', adminPassword);
    }
    if (bearer) {
        headers.set('authorization', `Bearer ${bearer}`);
    }
    let payload;
    if (body !== undefined) {
        headers.set('content-type', 'application/json');
        payload = JSON.stringify(body);
    }
    const response = await workerModule.fetch(new Request(`http://mailbox.test${pathname}`, {
        method,
        headers,
        body: payload,
    }), env);
    const text = await response.text();
    return { status: response.status, text };
}

function revealsAccess(text) {
    return /"jwt"\s*:/.test(text)
        || /"needAuth"\s*:\s*false/.test(text)
        || text.includes(MAIL_MARKER)
        || text.includes('"status":"ok"')
        || text.includes(HELD_ADDRESS);
}

function assertLocked(step, response) {
    assert.equal(
        response.status,
        429,
        `${step}: expected HTTP 429 after failed access-password guesses, got ${response.status}`,
    );
    assert.equal(
        revealsAccess(response.text),
        false,
        `${step}: lockout response still grants mailbox access`,
    );
}

async function wrongSiteGuesses(env, ip, pathname, extra = {}) {
    const responses = [];
    for (let attempt = 1; attempt <= FAILURES_BEFORE_LOCKOUT; attempt++) {
        const forwardedFor = extra.rotateForwardedFor ? `198.51.100.${attempt}` : undefined;
        responses.push(await call(env, {
            method: extra.method,
            pathname,
            ip,
            forwardedFor,
            sitePassword: `wrong-site-guess-${ip}-${attempt}`,
            bearer: extra.bearer,
            body: extra.body,
        }));
    }
    return responses;
}

async function signMailboxToken(address, addressId) {
    const { Jwt } = await import('hono/utils/jwt');
    return Jwt.sign({ address, address_id: addressId }, JWT_SECRET, 'HS256');
}

test('private site and admin passwords lock out after repeated guesses', { concurrency: false }, async (t) => {
    const bundled = await bundleWorker();
    workerModule = bundled.worker;
    t.after(async () => {
        await rm(bundled.outDir, { recursive: true, force: true });
    });

    await t.test('a wrong site password is rejected and a first correct guess is accepted', async () => {
        const db = openDatabase();
        const env = createEnv(db);
        const ip = nextIp();
        const rejected = await call(env, {
            method: 'GET',
            pathname: '/open_api/settings',
            ip,
            sitePassword: 'wrong-site-guess-control',
        });
        assert.equal(rejected.status, 200);
        assert.match(rejected.text, /"needAuth"\s*:\s*true/);

        const missing = await call(env, {
            method: 'POST',
            pathname: '/api/new_address',
            ip,
            body: { name: 'missingauth', domain: 'example.test' },
        });
        assert.equal(missing.status, 401);
        assert.equal(missing.text, PRIVATE_SITE_MSG);
        assert.equal(addressExists(db, 'missingauth@example.test'), false);

        const createdName = 'openedbox';
        const created = await call(env, {
            method: 'POST',
            pathname: '/api/new_address',
            ip,
            sitePassword: SITE_PASSWORD,
            body: { name: createdName, domain: 'example.test' },
        });
        assert.equal(created.status, 200, `create address status ${created.status}`);
        assert.equal(revealsAccess(created.text), true);
        assert.equal(addressExists(db, `${createdName}@example.test`), true);

        const token = await signMailboxToken(HELD_ADDRESS, 1);
        const mail = await call(env, {
            method: 'GET',
            pathname: '/api/mails?limit=10&offset=0',
            ip,
            sitePassword: SITE_PASSWORD,
            bearer: token,
        });
        assert.equal(mail.status, 200, `list mail status ${mail.status}`);
        assert.equal(mail.text.includes(MAIL_MARKER), true);

        const login = await call(env, {
            method: 'POST',
            pathname: '/api/address_login',
            ip,
            sitePassword: SITE_PASSWORD,
            body: { email: HELD_ADDRESS, password: ADDRESS_PASSWORD },
        });
        assert.equal(login.status, 200, `address login status ${login.status}`);
        assert.match(login.text, /"jwt"\s*:/);

        const admin = await call(env, {
            method: 'GET',
            pathname: '/admin/address?limit=10&offset=0',
            ip,
            adminPassword: ADMIN_PASSWORD,
        });
        assert.equal(admin.status, 200, `admin address list status ${admin.status}`);
        assert.equal(admin.text.includes(HELD_ADDRESS), true);
    });

    await t.test('settings guesses and later mailbox calls share one per-address counter', async () => {
        const db = openDatabase();
        const env = createEnv(db);
        const ip = nextIp();
        const guesses = await wrongSiteGuesses(env, ip, '/open_api/settings');
        for (const guess of guesses) {
            assert.equal(guess.status, 200);
            assert.match(guess.text, /"needAuth"\s*:\s*true/);
        }

        const settings = await call(env, {
            method: 'GET',
            pathname: '/open_api/settings',
            ip,
            sitePassword: SITE_PASSWORD,
        });
        assertLocked('open settings after guesses', settings);

        const name = 'fromsettings';
        const created = await call(env, {
            method: 'POST',
            pathname: '/api/new_address',
            ip,
            sitePassword: SITE_PASSWORD,
            body: { name, domain: 'example.test' },
        });
        assertLocked('create address after settings guesses', created);
        assert.equal(addressExists(db, `${name}@example.test`), false);

        const otherIp = nextIp();
        const other = await call(env, {
            method: 'GET',
            pathname: '/open_api/settings',
            ip: otherIp,
            sitePassword: SITE_PASSWORD,
        });
        assert.equal(other.status, 200);
        assert.match(other.text, /"needAuth"\s*:\s*false/);
    });

    await t.test('create-address guesses do not create a mailbox when the correct password is locked out', async () => {
        const db = openDatabase();
        const env = createEnv(db);
        const ip = nextIp();
        const guesses = await wrongSiteGuesses(env, ip, '/api/new_address', {
            method: 'POST',
            body: { name: 'ignored', domain: 'example.test' },
        });
        for (const guess of guesses) {
            assert.equal(guess.status, 401);
            assert.equal(guess.text, PRIVATE_SITE_MSG);
        }
        assert.equal(addressExists(db, 'ignored@example.test'), false);

        const name = 'lockedbox';
        const created = await call(env, {
            method: 'POST',
            pathname: '/api/new_address',
            ip,
            sitePassword: SITE_PASSWORD,
            body: { name, domain: 'example.test' },
        });
        assertLocked('create address', created);
        assert.equal(addressExists(db, `${name}@example.test`), false);
    });

    await t.test('list-mail guesses cannot be followed by a read with a held mailbox token', async () => {
        const db = openDatabase();
        const env = createEnv(db);
        const ip = nextIp();
        const token = await signMailboxToken(HELD_ADDRESS, 1);
        const guesses = await wrongSiteGuesses(env, ip, '/api/mails?limit=10&offset=0', {
            bearer: token,
        });
        for (const guess of guesses) {
            assert.equal(guess.status, 401);
            assert.equal(guess.text, PRIVATE_SITE_MSG);
            assert.equal(guess.text.includes(MAIL_MARKER), false);
        }
        const mail = await call(env, {
            method: 'GET',
            pathname: '/api/mails?limit=10&offset=0',
            ip,
            sitePassword: SITE_PASSWORD,
            bearer: token,
        });
        assertLocked('list mail', mail);
    });

    await t.test('address-login stays behind the same site-password counter', async () => {
        const db = openDatabase();
        const env = createEnv(db);
        const ip = nextIp();
        await wrongSiteGuesses(env, ip, '/api/mails?limit=10&offset=0');
        const login = await call(env, {
            method: 'POST',
            pathname: '/api/address_login',
            ip,
            sitePassword: SITE_PASSWORD,
            body: { email: HELD_ADDRESS, password: ADDRESS_PASSWORD },
        });
        assertLocked('address login', login);
    });

    await t.test('send-mail stays behind the same site-password counter', async () => {
        const db = openDatabase();
        const env = createEnv(db);
        const ip = nextIp();
        const token = await signMailboxToken(HELD_ADDRESS, 1);
        await wrongSiteGuesses(env, ip, '/api/new_address', {
            method: 'POST',
            body: { name: 'notcreated', domain: 'example.test' },
        });
        const sent = await call(env, {
            method: 'POST',
            pathname: '/api/send_mail',
            ip,
            sitePassword: SITE_PASSWORD,
            bearer: token,
            body: { to: 'other@example.test' },
        });
        assertLocked('send mail', sent);
        assert.equal(addressExists(db, 'notcreated@example.test'), false);
    });

    await t.test('rotating X-Forwarded-For does not reset the site-password counter', async () => {
        const db = openDatabase();
        const env = createEnv(db);
        const ip = nextIp();
        await wrongSiteGuesses(env, ip, '/open_api/settings', { rotateForwardedFor: true });
        const name = 'forwarded';
        const created = await call(env, {
            method: 'POST',
            pathname: '/api/new_address',
            ip,
            forwardedFor: '198.51.100.200',
            sitePassword: SITE_PASSWORD,
            body: { name, domain: 'example.test' },
        });
        assertLocked('create address after forwarded-for rotation', created);
        assert.equal(addressExists(db, `${name}@example.test`), false);
    });

    await t.test('omitting cf-connecting-ip does not skip the site-password counter', async () => {
        const db = openDatabase();
        const env = createEnv(db);
        const guesses = await wrongSiteGuesses(env, undefined, '/open_api/settings');
        for (const guess of guesses) {
            assert.equal(guess.status, 200);
            assert.match(guess.text, /"needAuth"\s*:\s*true/);
        }
        const name = 'noheader';
        const created = await call(env, {
            method: 'POST',
            pathname: '/api/new_address',
            sitePassword: SITE_PASSWORD,
            body: { name, domain: 'example.test' },
        });
        assertLocked('create address without client ip header', created);
        assert.equal(addressExists(db, `${name}@example.test`), false);

        const fresh = await call(env, {
            method: 'GET',
            pathname: '/open_api/settings',
            ip: nextIp(),
            sitePassword: SITE_PASSWORD,
        });
        assert.equal(fresh.status, 200);
        assert.match(fresh.text, /"needAuth"\s*:\s*false/);
    });

    await t.test('a limiter that allows every request is not the access-password counter', async () => {
        const db = openDatabase();
        const limiterCalls = [];
        const env = createEnv(db, {
            RATE_LIMITER: {
                async limit(arg) {
                    limiterCalls.push(arg);
                    return { success: true };
                },
            },
        });
        const ip = nextIp();
        await wrongSiteGuesses(env, ip, '/api/new_address', {
            method: 'POST',
            body: { name: 'limited', domain: 'example.test' },
        });
        assert.ok(limiterCalls.length >= FAILURES_BEFORE_LOCKOUT);
        for (const entry of limiterCalls) {
            assert.equal(entry.key, `/api/new_address|${ip}`);
        }
        const name = 'stilllocked';
        const created = await call(env, {
            method: 'POST',
            pathname: '/api/new_address',
            ip,
            sitePassword: SITE_PASSWORD,
            body: { name, domain: 'example.test' },
        });
        assertLocked('create address while request limiter allows the call', created);
        assert.equal(addressExists(db, `${name}@example.test`), false);
        assert.equal(addressExists(db, 'limited@example.test'), false);
    });

    await t.test('admin password guesses lock that client out of admin mailbox reads', async () => {
        const db = openDatabase();
        const env = createEnv(db);
        const ip = nextIp();
        for (let attempt = 1; attempt <= FAILURES_BEFORE_LOCKOUT; attempt++) {
            const guess = await call(env, {
                method: 'GET',
                pathname: '/admin/address?limit=10&offset=0',
                ip,
                adminPassword: `wrong-admin-guess-${attempt}`,
            });
            assert.equal(guess.status, 401);
            assert.equal(guess.text, ADMIN_PASSWORD_MSG);
            assert.equal(guess.text.includes(HELD_ADDRESS), false);
        }
        const locked = await call(env, {
            method: 'GET',
            pathname: '/admin/address?limit=10&offset=0',
            ip,
            adminPassword: ADMIN_PASSWORD,
        });
        assertLocked('admin address list', locked);

        const siteStillWorks = await call(env, {
            method: 'GET',
            pathname: '/open_api/settings',
            ip,
            sitePassword: SITE_PASSWORD,
        });
        assert.equal(siteStillWorks.status, 200);
        assert.match(siteStillWorks.text, /"needAuth"\s*:\s*false/);

        const otherAdmin = await call(env, {
            method: 'GET',
            pathname: '/admin/address?limit=10&offset=0',
            ip: nextIp(),
            adminPassword: ADMIN_PASSWORD,
        });
        assert.equal(otherAdmin.status, 200);
        assert.equal(otherAdmin.text.includes(HELD_ADDRESS), true);
    });
});
