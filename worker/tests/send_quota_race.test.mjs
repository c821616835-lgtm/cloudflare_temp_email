// These tests exercise POST /api/send_mail, POST /external/api/send_mail, and
// POST /user_api/verify_code. They fail while a send is allowed to finish
// before the address_sender balance is reserved. SMTP uses the same sendMail
// balance read and update; admin send passes isAdmin and skips the quota.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import Module from 'node:module';
import path from 'node:path';
import { after, before, test } from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { Jwt } from 'hono/utils/jwt';

import { MemoryKv, SqliteD1 } from './d1-sqlite.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const SCHEMA = readFileSync(path.resolve(HERE, '../../db/schema.sql'), 'utf8');

const JWT_SECRET = 'test-jwt-secret';
const DOMAIN = 'mail.test';
const MAILBOX = `sender@${DOMAIN}`;
const OTHER_MAILBOX = `other@${DOMAIN}`;
const VERIFY_SENDER = `verify@${DOMAIN}`;
const RESEND_TOKEN = 'test-placeholder-token';
const PARALLEL = 8;

let worker;
let server;
let provider;

function armProvider(mode) {
    let releaseHold = () => {};
    const hold = new Promise((resolve) => {
        releaseHold = resolve;
    });
    const attempts = [];
    provider = {
        mode,
        hold,
        releaseHold,
        attempts,
        accepted: 0,
    };
    return provider;
}

function wait(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
}

async function listen() {
    const httpServer = http.createServer(async (req, res) => {
        const chunks = [];
        for await (const chunk of req) {
            chunks.push(chunk);
        }
        const raw = Buffer.concat(chunks).toString('utf8');
        const body = raw ? JSON.parse(raw) : {};
        if (req.method !== 'POST' || req.url !== '/emails') {
            res.writeHead(404).end();
            return;
        }
        const current = provider;
        current.attempts.push(body);
        if (current.mode === 'reject') {
            res.writeHead(500, { 'content-type': 'application/json' });
            res.end(JSON.stringify({
                name: 'application_error',
                message: 'rejected',
            }));
            return;
        }
        if (current.mode === 'hold') {
            await current.hold;
        }
        current.accepted += 1;
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ id: 'accepted' }));
    });
    await new Promise((resolve) => httpServer.listen(0, '127.0.0.1', resolve));
    return httpServer;
}

function installCloudflareRequireStub() {
    const stubPath = path.resolve(HERE, '../node_modules/.cache/cloudflare-binding-stub.cjs');
    mkdirSync(path.dirname(stubPath), { recursive: true });
    writeFileSync(stubPath, [
        'class EmailMessage {',
        '  constructor(from, to, raw) { this.from = from; this.to = to; this.raw = raw; }',
        '}',
        'function connect() {',
        '  throw new Error("cloudflare:sockets is not called on the resend send path");',
        '}',
        'module.exports = { EmailMessage, connect };',
        '',
    ].join('\n'));
    const original = Module._resolveFilename;
    Module._resolveFilename = function resolveFilename(request, parent, isMain, options) {
        if (request === 'cloudflare:sockets' || request === 'cloudflare:email') {
            return stubPath;
        }
        return original.call(this, request, parent, isMain, options);
    };
}

async function bundleWorker() {
    const pnpmDir = path.resolve(HERE, '../node_modules/.pnpm');
    const esbuildDir = readdirSync(pnpmDir).find((name) => name.startsWith('esbuild@'));
    const esbuildPkg = path.join(pnpmDir, esbuildDir, 'node_modules/esbuild');
    const esbuildBin = path.join(esbuildPkg, 'bin/esbuild');
    if (spawnSync(esbuildBin, ['--version'], { encoding: 'utf8' }).status !== 0) {
        const installed = spawnSync(process.execPath, ['install.js'], {
            cwd: esbuildPkg,
            encoding: 'utf8',
        });
        if (installed.status !== 0) {
            throw new Error(installed.stderr || installed.stdout || 'esbuild install failed');
        }
    }
    const esbuildMain = path.join(esbuildPkg, 'lib/main.js');
    const esbuild = (await import(pathToFileURL(esbuildMain).href)).default;
    const outdir = path.resolve(HERE, '../node_modules/.cache');
    mkdirSync(outdir, { recursive: true });
    const outfile = path.join(outdir, 'send-quota-worker.mjs');
    await esbuild.build({
        absWorkingDir: path.resolve(HERE, '..'),
        entryPoints: ['src/worker.ts'],
        bundle: true,
        format: 'esm',
        platform: 'node',
        packages: 'external',
        outfile,
        external: ['cloudflare:email', 'cloudflare:sockets'],
    });
    return outfile;
}

before(async () => {
    server = await listen();
    const { port } = server.address();
    process.env.RESEND_BASE_URL = `http://127.0.0.1:${port}`;
    armProvider('accept');
    installCloudflareRequireStub();
    const outfile = await bundleWorker();
    worker = (await import(pathToFileURL(outfile).href)).default;
});

after(async () => {
    await new Promise((resolve, reject) => {
        server.close((error) => error ? reject(error) : resolve());
    });
});

function openDb() {
    return new SqliteD1(SCHEMA);
}

function envFor(db, extra = {}) {
    return {
        DB: db,
        KV: new MemoryKv(),
        JWT_SECRET,
        DOMAINS: [DOMAIN],
        DEFAULT_DOMAINS: [DOMAIN],
        RESEND_TOKEN,
        ...extra,
    };
}

function seedMailbox(db, address, balance, enabled) {
    db.sqlite.prepare('INSERT INTO address (name) VALUES (?)').run(address);
    const row = db.sqlite.prepare('SELECT id FROM address WHERE name = ?').get(address);
    db.sqlite.prepare(
        'INSERT INTO address_sender (address, balance, enabled) VALUES (?, ?, ?)'
    ).run(address, balance, enabled);
    return row.id;
}

function balanceOf(db, address) {
    const row = db.sqlite.prepare(
        'SELECT balance FROM address_sender WHERE address = ?'
    ).get(address);
    return row ? row.balance : null;
}

async function mailboxJwt(addressId) {
    return Jwt.sign({
        address: MAILBOX,
        address_id: addressId,
    }, JWT_SECRET, 'HS256');
}

function mailBody(subject) {
    return {
        from_name: 'Sender',
        to_name: 'Dest',
        to_mail: 'dest@other.test',
        subject,
        content: 'hello',
        is_html: false,
    };
}

async function postSend(env, token, subject) {
    const response = await worker.fetch(new Request('http://worker.test/api/send_mail', {
        method: 'POST',
        headers: {
            'content-type': 'application/json',
            authorization: `Bearer ${token}`,
        },
        body: JSON.stringify(mailBody(subject)),
    }), env, {});
    return {
        status: response.status,
        text: await response.text(),
    };
}

async function postExternal(env, token, subject) {
    const response = await worker.fetch(new Request('http://worker.test/external/api/send_mail', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
            token,
            ...mailBody(subject),
        }),
    }), env, {});
    return {
        status: response.status,
        text: await response.text(),
    };
}

async function settleParallel(started, total) {
    const deadline = Date.now() + 3000;
    let lastAttempts = -1;
    let stableSince = Date.now();
    while (Date.now() < deadline) {
        const attempts = provider.attempts.length;
        const finished = started.filter((entry) => entry.done).length;
        if (attempts >= total || attempts + finished >= total) {
            break;
        }
        if (attempts !== lastAttempts) {
            lastAttempts = attempts;
            stableSince = Date.now();
        } else if (attempts > 0 && Date.now() - stableSince >= 400) {
            break;
        }
        await wait(10);
    }
    provider.releaseHold();
    return Promise.all(started.map((entry) => entry.promise));
}

function track(promise) {
    const entry = { done: false, promise: null };
    entry.promise = promise.then((value) => {
        entry.done = true;
        return value;
    }, (error) => {
        entry.done = true;
        throw error;
    });
    return entry;
}

test('a single credit is spent once and the next send is refused before delivery', async () => {
    const db = openDb();
    const addressId = seedMailbox(db, MAILBOX, 1, 1);
    seedMailbox(db, OTHER_MAILBOX, 5, 1);
    const env = envFor(db);
    const token = await mailboxJwt(addressId);
    armProvider('accept');

    const first = await postSend(env, token, 'one');
    const second = await postSend(env, token, 'two');

    assert.equal(first.status, 200, first.text);
    assert.equal(second.status, 400, second.text);
    assert.match(second.text, /No balance/);
    assert.equal(provider.accepted, 1);
    assert.equal(provider.attempts.length, 1);
    assert.equal(provider.attempts[0].from, `Sender <${MAILBOX}>`);
    assert.equal(provider.attempts[0].to, 'Dest <dest@other.test>');
    assert.equal(balanceOf(db, MAILBOX), 0);
    assert.equal(balanceOf(db, OTHER_MAILBOX), 5);
    db.close();
});

test('zero balance and a disabled sender do not reach the mail provider', async () => {
    const db = openDb();
    const emptyId = seedMailbox(db, MAILBOX, 0, 1);
    seedMailbox(db, OTHER_MAILBOX, 3, 0);
    const env = envFor(db);
    armProvider('accept');

    const empty = await postSend(env, await mailboxJwt(emptyId), 'empty');
    const disabledToken = await Jwt.sign({
        address: OTHER_MAILBOX,
        address_id: 2,
    }, JWT_SECRET, 'HS256');
    const disabled = await postSend(env, disabledToken, 'disabled');

    assert.equal(empty.status, 400, empty.text);
    assert.equal(disabled.status, 400, disabled.text);
    assert.equal(provider.attempts.length, 0);
    assert.equal(balanceOf(db, MAILBOX), 0);
    assert.equal(balanceOf(db, OTHER_MAILBOX), 3);
    db.close();
});

test('a provider rejection does not keep the credit spent', async () => {
    const db = openDb();
    const addressId = seedMailbox(db, MAILBOX, 1, 1);
    const env = envFor(db);
    const token = await mailboxJwt(addressId);
    armProvider('reject');

    const response = await postSend(env, token, 'fails');

    assert.equal(response.status, 400, response.text);
    assert.equal(provider.accepted, 0);
    assert.equal(balanceOf(db, MAILBOX), 1);
    const retry = armProvider('accept');
    const again = await postSend(env, token, 'retry');
    assert.equal(again.status, 200, again.text);
    assert.equal(retry.accepted, 1);
    assert.equal(balanceOf(db, MAILBOX), 0);
    db.close();
});

test('parallel sends with one credit deliver one message for that mailbox', async () => {
    const db = openDb();
    const addressId = seedMailbox(db, MAILBOX, 1, 1);
    seedMailbox(db, OTHER_MAILBOX, 4, 1);
    const env = envFor(db);
    const token = await mailboxJwt(addressId);
    armProvider('hold');

    const started = [];
    for (let i = 0; i < PARALLEL; i += 1) {
        started.push(track(postSend(env, token, `burst-${i}`)));
    }
    const responses = await settleParallel(started, PARALLEL);
    const ok = responses.filter((response) => response.status === 200);

    assert.equal(ok.length, 1, JSON.stringify(responses));
    assert.equal(provider.accepted, 1);
    assert.equal(provider.attempts.length, 1);
    assert.equal(provider.attempts[0].from, `Sender <${MAILBOX}>`);
    assert.equal(provider.attempts[0].to, 'Dest <dest@other.test>');
    assert.equal(balanceOf(db, MAILBOX), 0);
    assert.equal(balanceOf(db, OTHER_MAILBOX), 4);
    db.close();
});

test('parallel external sends with one credit deliver one message', async () => {
    const db = openDb();
    const addressId = seedMailbox(db, MAILBOX, 1, 1);
    const env = envFor(db);
    const token = await mailboxJwt(addressId);
    armProvider('hold');

    const started = [];
    for (let i = 0; i < PARALLEL; i += 1) {
        started.push(track(postExternal(env, token, `external-${i}`)));
    }
    const responses = await settleParallel(started, PARALLEL);
    const ok = responses.filter((response) => response.status === 200);

    assert.equal(ok.length, 1, JSON.stringify(responses));
    assert.equal(provider.accepted, 1);
    assert.equal(provider.attempts.length, 1);
    assert.equal(provider.attempts[0].from, `Sender <${MAILBOX}>`);
    assert.equal(balanceOf(db, MAILBOX), 0);
    db.close();
});

test('parallel verification sends spend the sender credit once', async () => {
    const db = openDb();
    seedMailbox(db, VERIFY_SENDER, 1, 1);
    db.sqlite.prepare(
        'INSERT INTO settings (key, value) VALUES (?, ?)'
    ).run('user_settings', JSON.stringify({
        enable: true,
        enableMailVerify: true,
        verifyMailSender: VERIFY_SENDER,
    }));
    const env = envFor(db);
    armProvider('hold');

    const started = [];
    for (let i = 0; i < PARALLEL; i += 1) {
        const promise = worker.fetch(new Request('http://worker.test/user_api/verify_code', {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ email: `person${i}@other.test` }),
        }), env, {}).then(async (response) => ({
            status: response.status,
            text: await response.text(),
        }));
        started.push(track(promise));
    }
    const responses = await settleParallel(started, PARALLEL);
    const ok = responses.filter((response) => response.status === 200);

    assert.equal(ok.length, 1, JSON.stringify(responses));
    assert.equal(provider.accepted, 1);
    assert.equal(provider.attempts.length, 1);
    assert.equal(provider.attempts[0].from, `Temp Mail Verify <${VERIFY_SENDER}>`);
    assert.equal(balanceOf(db, VERIFY_SENDER), 0);
    db.close();
});
