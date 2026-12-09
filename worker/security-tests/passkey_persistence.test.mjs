/**
 * Security spec for passkey authentication persistence.
 *
 * These tests exercise the worker's real passkey, login, verified-registration,
 * and admin password-reset routes. They fail while a passkey planted with a
 * user token still mints a new user token after the password is replaced, or
 * while a ceremony for an origin other than FRONTEND_URL is accepted.
 *
 * Run from worker/:
 *   node --test security-tests/passkey_persistence.test.mjs
 */

import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { mkdtempSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { pathToFileURL, fileURLToPath } from 'node:url';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';

import { isoBase64URL, isoCBOR } from '@simplewebauthn/server/helpers';

const workerDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const FRONTEND_URL = 'https://mail.example.test';
const SITE_RP_ID = 'mail.example.test';
const SITE_ORIGIN = FRONTEND_URL;
const ATTACKER_ORIGIN = 'https://attacker.example';
const ATTACKER_RP_ID = 'attacker.example';
const MAIL_DOMAIN = 'example.test';
const ADMIN_AUTH = 'placeholder-admin-auth';
const JWT_SECRET = 'placeholder-jwt-secret';
const ORIGINAL_PASSWORD = 'placeholder-password';
const REPLACED_PASSWORD = 'placeholder-new-password';
const VERIFY_CODE = 'placeholder-verify-code';
const MAILBOX_MARKER = 'mailbox-marker-for-passkey-test';

const workerModuleUrl = await bundleWorker();

test('admin password reset must stop a planted passkey from issuing a new user token', async () => {
    const harness = await createHarness();
    const account = await createAccount(harness, 'owner@example.test');
    const planted = await plantPasskey(harness, account.token, {
        rpId: SITE_RP_ID,
        origin: SITE_ORIGIN,
    });

    const beforeReset = await authenticatePasskey(harness, planted, {
        rpId: SITE_RP_ID,
        origin: SITE_ORIGIN,
    });
    assert.equal(beforeReset.status, 200, beforeReset.text);
    assert.equal(typeof beforeReset.json.jwt, 'string');
    const mailbox = await harness.call(
        `/user_api/mails?limit=20&offset=0`,
        { token: beforeReset.json.jwt },
    );
    assert.equal(mailbox.status, 200, mailbox.text);
    assert.equal(mailbox.json.count, 1);
    assert.ok(mailbox.json.results.some((row) => String(row.raw).includes(MAILBOX_MARKER)));

    const reset = await harness.call(`/admin/users/${account.userId}/reset_password`, {
        method: 'POST',
        admin: true,
        body: { password: REPLACED_PASSWORD },
    });
    assert.equal(reset.status, 200, reset.text);

    const oldLogin = await harness.call('/user_api/login', {
        method: 'POST',
        body: { email: account.email, password: ORIGINAL_PASSWORD },
    });
    assert.notEqual(oldLogin.status, 200, oldLogin.text);
    const newLogin = await harness.call('/user_api/login', {
        method: 'POST',
        body: { email: account.email, password: REPLACED_PASSWORD },
    });
    assert.equal(newLogin.status, 200, newLogin.text);

    const afterReset = await authenticatePasskey(harness, planted, {
        rpId: SITE_RP_ID,
        origin: SITE_ORIGIN,
    });
    if (afterReset.json && typeof afterReset.json.jwt === 'string') {
        const stillReadable = await harness.call('/user_api/mails?limit=20&offset=0', {
            token: afterReset.json.jwt,
        });
        assert.equal(stillReadable.status, 200, stillReadable.text);
        assert.ok(stillReadable.json.results.some((row) => String(row.raw).includes(MAILBOX_MARKER)));
    }
    assertNoUserToken(afterReset);

    const remaining = await harness.call('/user_api/passkey', { token: newLogin.json.jwt });
    assert.equal(remaining.status, 200, remaining.text);
    assert.deepEqual(remaining.json, []);
    assert.equal(harness.passkeyCount(account.userId), 0);
});

test('verified registration password overwrite must stop a planted passkey from issuing a new user token', async () => {
    const harness = await createHarness();
    await enableVerifiedRegistration(harness);
    const email = 'verified-owner@example.test';
    await registerVerified(harness, email, ORIGINAL_PASSWORD);
    const login = await harness.call('/user_api/login', {
        method: 'POST',
        body: { email, password: ORIGINAL_PASSWORD },
    });
    assert.equal(login.status, 200, login.text);
    const userId = payloadOf(login.json.jwt).user_id;
    const planted = await plantPasskey(harness, login.json.jwt, {
        rpId: SITE_RP_ID,
        origin: SITE_ORIGIN,
    });
    assert.equal(planted.registration.status, 200, planted.registration.text);
    const beforeChange = await authenticatePasskey(harness, planted, {
        rpId: SITE_RP_ID,
        origin: SITE_ORIGIN,
    });
    assert.equal(beforeChange.status, 200);
    assert.equal(typeof beforeChange.json.jwt, 'string');

    await registerVerified(harness, email, REPLACED_PASSWORD);
    const oldLogin = await harness.call('/user_api/login', {
        method: 'POST',
        body: { email, password: ORIGINAL_PASSWORD },
    });
    assert.notEqual(oldLogin.status, 200, oldLogin.text);
    const newLogin = await harness.call('/user_api/login', {
        method: 'POST',
        body: { email, password: REPLACED_PASSWORD },
    });
    assert.equal(newLogin.status, 200, newLogin.text);

    const afterChange = await authenticatePasskey(harness, planted, {
        rpId: SITE_RP_ID,
        origin: SITE_ORIGIN,
    });
    assertNoUserToken(afterChange);

    const remaining = await harness.call('/user_api/passkey', { token: newLogin.json.jwt });
    assert.equal(remaining.status, 200, remaining.text);
    assert.deepEqual(remaining.json, []);
    assert.equal(harness.passkeyCount(userId), 0);
});

test('deleting a user must remove planted passkeys so a reused user id cannot sign in', async () => {
    const harness = await createHarness();
    const account = await createAccount(harness, 'deleted-owner@example.test');
    const planted = await plantPasskey(harness, account.token, {
        rpId: SITE_RP_ID,
        origin: SITE_ORIGIN,
    });
    const beforeDelete = await authenticatePasskey(harness, planted, {
        rpId: SITE_RP_ID,
        origin: SITE_ORIGIN,
    });
    assert.equal(beforeDelete.status, 200);
    assert.equal(typeof beforeDelete.json.jwt, 'string');
    const deleted = await harness.call(`/admin/users/${account.userId}`, {
        method: 'DELETE',
        admin: true,
    });
    assert.equal(deleted.status, 200, deleted.text);

    const replacement = await createAccount(harness, 'replacement@example.test');
    const afterDelete = await authenticatePasskey(harness, planted, {
        rpId: SITE_RP_ID,
        origin: SITE_ORIGIN,
    });
    if (afterDelete.json && typeof afterDelete.json.jwt === 'string') {
        assert.equal(payloadOf(afterDelete.json.jwt).user_email, replacement.email);
        const inherited = await harness.call('/user_api/mails?limit=20&offset=0', {
            token: afterDelete.json.jwt,
        });
        assert.equal(inherited.status, 200, inherited.text);
        assert.ok(inherited.json.results.some((row) => String(row.raw).includes(MAILBOX_MARKER)));
    }
    assertNoUserToken(afterDelete);
    assert.equal(harness.passkeyCount(account.userId), 0);
    assert.equal(harness.passkeyCount(replacement.userId), 0);

    const replacementPasskeys = await harness.call('/user_api/passkey', {
        token: replacement.token,
    });
    assert.equal(replacementPasskeys.status, 200, replacementPasskeys.text);
    assert.deepEqual(replacementPasskeys.json, []);
});

test('passkey registration and login must reject an origin other than the configured site', async () => {
    const harness = await createHarness();
    const account = await createAccount(harness, 'origin-owner@example.test');
    const planted = await plantPasskey(harness, account.token, {
        rpId: ATTACKER_RP_ID,
        origin: ATTACKER_ORIGIN,
    });
    assert.notEqual(planted.registration.status, 200);
    assert.equal(harness.passkeyCount(account.userId), 0);

    const login = await authenticatePasskey(harness, planted, {
        rpId: ATTACKER_RP_ID,
        origin: ATTACKER_ORIGIN,
    });
    assertNoUserToken(login);
});

test('a passkey authentication response cannot be replayed', async () => {
    const harness = await createHarness();
    const account = await createAccount(harness, 'replay-owner@example.test');
    const planted = await plantPasskey(harness, account.token, {
        rpId: SITE_RP_ID,
        origin: SITE_ORIGIN,
    });
    const first = await authenticatePasskey(harness, planted, {
        rpId: SITE_RP_ID,
        origin: SITE_ORIGIN,
    });
    assert.equal(first.status, 200, first.text);
    assert.equal(typeof first.json.jwt, 'string');

    const replay = await harness.call('/user_api/passkey/authenticate_response', {
        method: 'POST',
        body: first.requestBody,
    });
    assertNoUserToken(replay);
});

function assertNoUserToken(response) {
    const jwt = response.json && response.json.jwt;
    assert.equal(typeof jwt, 'undefined', `passkey login issued a user token (status ${response.status})`);
    assert.notEqual(response.status, 200);
}

async function createHarness() {
    const { DatabaseSync: Sqlite } = { DatabaseSync };
    const sqlite = new Sqlite(':memory:');
    const kvStore = new Map();
    const env = {
        DB: createD1(sqlite),
        KV: {
            async get(key) {
                return kvStore.has(key) ? kvStore.get(key) : null;
            },
            async put(key, value) {
                kvStore.set(key, String(value));
            },
        },
        JWT_SECRET,
        FRONTEND_URL,
        DOMAINS: [MAIL_DOMAIN],
        DEFAULT_DOMAINS: [MAIL_DOMAIN],
        ADMIN_PASSWORDS: [ADMIN_AUTH],
        DEFAULT_LANG: 'en',
        TITLE: 'Temp Mail',
    };
    const { default: worker } = await import(workerModuleUrl);
    const executionCtx = {
        waitUntil() { },
        passThroughOnException() { },
    };
    return {
        env,
        sqlite,
        kvStore,
        passkeyCount(userId) {
            const row = sqlite.prepare(
                'SELECT COUNT(*) AS count FROM user_passkeys WHERE user_id = ?',
            ).get(userId);
            return Number(row.count);
        },
        async call(pathname, { method = 'GET', token, admin = false, body } = {}) {
            const headers = { 'content-type': 'application/json' };
            if (token) headers['x-user-token'] = token;
            if (admin) headers['x-admin-auth'] = ADMIN_AUTH;
            const response = await worker.fetch(new Request(`https://worker.test${pathname}`, {
                method,
                headers,
                body: body === undefined ? undefined : JSON.stringify(body),
            }), env, executionCtx);
            const text = await response.text();
            let json = null;
            if (text) {
                try {
                    json = JSON.parse(text);
                } catch {
                    json = null;
                }
            }
            return { status: response.status, text, json };
        },
    };
}

async function createAccount(harness, email) {
    if (!harness.initialized) {
        const init = await harness.call('/admin/db_initialize', { method: 'POST', admin: true });
        assert.equal(init.status, 200, init.text);
        harness.initialized = true;
    }
    const created = await harness.call('/admin/users', {
        method: 'POST',
        admin: true,
        body: { email, password: ORIGINAL_PASSWORD },
    });
    assert.equal(created.status, 200, created.text);
    const login = await harness.call('/user_api/login', {
        method: 'POST',
        body: { email, password: ORIGINAL_PASSWORD },
    });
    assert.equal(login.status, 200, login.text);
    const userId = payloadOf(login.json.jwt).user_id;
    harness.addressSeq = (harness.addressSeq || 0) + 1;
    const address = await harness.call('/admin/new_address', {
        method: 'POST',
        admin: true,
        body: {
            name: `box${harness.addressSeq}`,
            domain: MAIL_DOMAIN,
            enablePrefix: false,
        },
    });
    assert.equal(address.status, 200, address.text);
    const bound = await harness.call('/admin/users/bind_address', {
        method: 'POST',
        admin: true,
        body: { user_id: userId, address: address.json.address },
    });
    assert.equal(bound.status, 200, bound.text);
    harness.sqlite.prepare(
        'INSERT INTO raw_mails (source, address, raw, message_id) VALUES (?, ?, ?, ?)',
    ).run('fixture', address.json.address, MAILBOX_MARKER, `marker-${userId}`);
    return { email, userId, token: login.json.jwt, address: address.json.address };
}

async function enableVerifiedRegistration(harness) {
    const init = await harness.call('/admin/db_initialize', { method: 'POST', admin: true });
    assert.equal(init.status, 200, init.text);
    harness.initialized = true;
    const saved = await harness.call('/admin/user_settings', {
        method: 'POST',
        admin: true,
        body: {
            enable: true,
            enableMailVerify: true,
            verifyMailSender: `verify@${MAIL_DOMAIN}`,
            enableMailAllowList: false,
            mailAllowList: [],
            maxAddressCount: 5,
        },
    });
    assert.equal(saved.status, 200, saved.text);
}

async function registerVerified(harness, email, password) {
    harness.kvStore.set(`temp-mail:${email}`, VERIFY_CODE);
    const registered = await harness.call('/user_api/register', {
        method: 'POST',
        body: { email, password, code: VERIFY_CODE },
    });
    assert.equal(registered.status, 200, registered.text);
    return registered;
}

async function plantPasskey(harness, token, { rpId, origin }) {
    let registration = null;
    let credential = null;
    let options = null;
    for (let attempt = 0; attempt < 5; attempt += 1) {
        const request = await harness.call('/user_api/passkey/register_request', {
            method: 'POST',
            token,
            body: { domain: rpId },
        });
        if (request.status !== 200) {
            return { registration: request, credential: null, privateKey: null, credentialId: null };
        }
        options = request.json;
        credential = await createRegistrationCredential(options.challenge, { rpId, origin });
        registration = await harness.call('/user_api/passkey/register_response', {
            method: 'POST',
            token,
            body: {
                credential: credential.response,
                origin,
                passkey_name: 'planted-passkey',
            },
        });
        if (registration.status === 200) break;
    }
    assert.ok(registration, 'registration was not attempted');
    return {
        registration,
        privateKey: credential && credential.privateKey,
        credentialId: credential && credential.credentialId,
    };
}

async function authenticatePasskey(harness, planted, { rpId, origin }) {
    const request = await harness.call('/user_api/passkey/authenticate_request', {
        method: 'POST',
        body: { domain: rpId },
    });
    if (request.status !== 200 || !planted.privateKey) {
        return { ...request, requestBody: null };
    }
    const credential = await createAuthenticationCredential(request.json.challenge, planted, {
        rpId,
        origin,
    });
    const requestBody = { domain: rpId, credential, origin };
    const response = await harness.call('/user_api/passkey/authenticate_response', {
        method: 'POST',
        body: requestBody,
    });
    return { ...response, requestBody };
}

async function createRegistrationCredential(challenge, { rpId, origin }) {
    const keyPair = await crypto.subtle.generateKey(
        { name: 'ECDSA', namedCurve: 'P-256' },
        true,
        ['sign', 'verify'],
    );
    const jwk = await crypto.subtle.exportKey('jwk', keyPair.publicKey);
    const coseKey = new Map([
        [1, 2],
        [3, -7],
        [-1, 1],
        [-2, isoBase64URL.toBuffer(jwk.x)],
        [-3, isoBase64URL.toBuffer(jwk.y)],
    ]);
    let publicKey = bytesFrom(isoCBOR.encode(coseKey));
    publicKey = bytesFrom(isoCBOR.encode(isoCBOR.decodeFirst(publicKey)));
    const credentialId = crypto.getRandomValues(new Uint8Array(16));
    const rpIdHash = new Uint8Array(await crypto.subtle.digest(
        'SHA-256',
        new TextEncoder().encode(rpId),
    ));
    const authData = concatBytes([
        rpIdHash,
        Uint8Array.of(0x45),
        uint32be(0),
        new Uint8Array(16),
        uint16be(credentialId.byteLength),
        credentialId,
        publicKey,
    ]);
    const attestationObject = bytesFrom(isoCBOR.encode(new Map([
        ['fmt', 'none'],
        ['attStmt', new Map()],
        ['authData', authData],
    ])));
    const clientDataJSON = utf8Bytes(JSON.stringify({
        type: 'webauthn.create',
        challenge,
        origin,
    }));
    return {
        privateKey: keyPair.privateKey,
        credentialId,
        response: {
            id: isoBase64URL.fromBuffer(credentialId),
            rawId: isoBase64URL.fromBuffer(credentialId),
            type: 'public-key',
            response: {
                clientDataJSON: isoBase64URL.fromBuffer(clientDataJSON),
                attestationObject: isoBase64URL.fromBuffer(attestationObject),
                transports: ['internal'],
            },
            clientExtensionResults: {},
        },
    };
}

async function createAuthenticationCredential(challenge, planted, { rpId, origin }) {
    const clientDataJSON = utf8Bytes(JSON.stringify({
        type: 'webauthn.get',
        challenge,
        origin,
    }));
    const clientDataHash = new Uint8Array(await crypto.subtle.digest('SHA-256', clientDataJSON));
    const rpIdHash = new Uint8Array(await crypto.subtle.digest(
        'SHA-256',
        new TextEncoder().encode(rpId),
    ));
    const authenticatorData = concatBytes([
        rpIdHash,
        Uint8Array.of(0x05),
        uint32be(0),
    ]);
    const rawSignature = new Uint8Array(await crypto.subtle.sign(
        { name: 'ECDSA', hash: 'SHA-256' },
        planted.privateKey,
        concatBytes([authenticatorData, clientDataHash]),
    ));
    const signature = derEncodeEcdsaSignature(rawSignature);
    const id = isoBase64URL.fromBuffer(planted.credentialId);
    return {
        id,
        rawId: id,
        type: 'public-key',
        response: {
            clientDataJSON: isoBase64URL.fromBuffer(clientDataJSON),
            authenticatorData: isoBase64URL.fromBuffer(authenticatorData),
            signature: isoBase64URL.fromBuffer(signature),
            userHandle: id,
        },
        clientExtensionResults: {},
    };
}

function payloadOf(jwt) {
    return JSON.parse(Buffer.from(jwt.split('.')[1], 'base64url').toString('utf8'));
}

function createD1(sqlite) {
    return {
        prepare(sql) {
            const statement = sqlite.prepare(sql);
            const bound = {
                params: [],
                bind(...params) {
                    this.params = params;
                    return this;
                },
                async all() {
                    const results = statement.all(...this.params);
                    return { results, success: true, meta: {} };
                },
                async first(column) {
                    const row = statement.get(...this.params);
                    if (row == null) return null;
                    if (column !== undefined) return row[column];
                    return row;
                },
                async run() {
                    statement.run(...this.params);
                    return { success: true, meta: {} };
                },
            };
            return bound;
        },
        async exec(sql) {
            sqlite.exec(sql);
        },
    };
}

async function bundleWorker() {
    const pnpmDir = path.join(workerDir, 'node_modules', '.pnpm');
    const esbuildDir = readdirSync(pnpmDir).find((name) => name.startsWith('esbuild@'));
    const require = createRequire(path.join(pnpmDir, esbuildDir, 'node_modules', 'esbuild', 'package.json'));
    const esbuild = require('esbuild');
    const outfile = path.join(mkdtempSync(path.join(tmpdir(), 'passkey-worker-')), 'worker.mjs');
    await esbuild.build({
        absWorkingDir: workerDir,
        entryPoints: [path.join(workerDir, 'src', 'worker.ts')],
        bundle: true,
        format: 'esm',
        platform: 'node',
        banner: {
            js: [
                "import { createRequire as __createRequire } from 'node:module';",
                'const require = __createRequire(import.meta.url);',
            ].join('\n'),
        },
        outfile,
        logLevel: 'silent',
        plugins: [{
            name: 'cloudflare-stub',
            setup(build) {
                build.onResolve({ filter: /^cloudflare:/ }, (args) => ({
                    path: args.path,
                    namespace: 'cloudflare-stub',
                }));
                build.onLoad({ filter: /.*/, namespace: 'cloudflare-stub' }, () => ({
                    contents: [
                        'export function connect() { throw new Error("cloudflare sockets stub"); }',
                        'export class EmailMessage {}',
                    ].join('\n'),
                    loader: 'js',
                }));
            },
        }],
    });
    return pathToFileURL(outfile).href;
}

function bytesFrom(value) {
    return value instanceof Uint8Array ? value : Uint8Array.from(value);
}

function concatBytes(parts) {
    const length = parts.reduce((sum, part) => sum + part.byteLength, 0);
    const out = new Uint8Array(length);
    let offset = 0;
    for (const part of parts) {
        out.set(part, offset);
        offset += part.byteLength;
    }
    return out;
}

function uint32be(value) {
    const out = new Uint8Array(4);
    new DataView(out.buffer).setUint32(0, value, false);
    return out;
}

function uint16be(value) {
    const out = new Uint8Array(2);
    new DataView(out.buffer).setUint16(0, value, false);
    return out;
}

function utf8Bytes(value) {
    return new TextEncoder().encode(value);
}

function derEncodeEcdsaSignature(raw) {
    const r = derEncodeInteger(raw.subarray(0, raw.byteLength / 2));
    const s = derEncodeInteger(raw.subarray(raw.byteLength / 2));
    const bodyLength = r.byteLength + s.byteLength;
    const out = new Uint8Array(2 + bodyLength);
    out[0] = 0x30;
    out[1] = bodyLength;
    out.set(r, 2);
    out.set(s, 2 + r.byteLength);
    return out;
}

function derEncodeInteger(bytes) {
    let start = 0;
    while (start < bytes.byteLength - 1 && bytes[start] === 0) start += 1;
    let body = bytes.subarray(start);
    if ((body[0] & 0x80) !== 0) {
        const padded = new Uint8Array(body.byteLength + 1);
        padded.set(body, 1);
        body = padded;
    }
    const out = new Uint8Array(2 + body.byteLength);
    out[0] = 0x02;
    out[1] = body.byteLength;
    out.set(body, 2);
    return out;
}
