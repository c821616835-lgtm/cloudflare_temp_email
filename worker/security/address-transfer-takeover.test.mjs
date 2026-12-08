// Fails while address transfer deletes the address row and inserts it again as
// separate commits. Passes once that name cannot be claimed by another insert
// in between, and the intended recipient still owns the mailbox.
//
// Run from worker/:
//   node --test security/address-transfer-takeover.test.mjs

import assert from 'node:assert/strict';
import { registerHooks } from 'node:module';
import { mkdtempSync, readdirSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import test from 'node:test';

registerHooks({
    resolve(specifier, context, nextResolve) {
        if (specifier.startsWith('cloudflare:')) {
            return { url: specifier, shortCircuit: true };
        }
        return nextResolve(specifier, context);
    },
    load(url, context, nextLoad) {
        if (url.startsWith('cloudflare:')) {
            return {
                format: 'commonjs',
                source: 'module.exports = {};',
                shortCircuit: true,
            };
        }
        return nextLoad(url, context);
    },
});
const esbuildPackage = readdirSync(new URL('../node_modules/.pnpm/', import.meta.url))
    .find((name) => name.startsWith('esbuild@'));
const { default: esbuild } = await import(new URL(
    `../node_modules/.pnpm/${esbuildPackage}/node_modules/esbuild/lib/main.js`,
    import.meta.url
));

import { createD1Harness } from './d1-sqlite.mjs';

const JWT_SECRET = 'test-jwt-secret';
const OWNER_EMAIL = 'owner@example.com';
const TARGET_EMAIL = 'target@example.com';
const OWNER_PASSWORD = 'owner-password-placeholder';
const TARGET_PASSWORD = 'target-password-placeholder';
const DOMAIN = 'xxx.xxx1';
const INBOX_MARKER = 'prior-owner-inbox-marker';

const workerRoot = new URL('..', import.meta.url);

function redact(text) {
    return String(text).replace(/eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/g, '[redacted-jwt]');
}

async function loadApp() {
    const outfile = new URL('../node_modules/.cache/address-transfer-worker.mjs', import.meta.url).pathname;
    await esbuild.build({
        entryPoints: [new URL('./src/worker.ts', workerRoot).pathname],
        bundle: true,
        format: 'esm',
        platform: 'node',
        target: 'node22',
        packages: 'external',
        outfile,
        plugins: [{
            name: 'cloudflare-builtins',
            setup(build) {
                build.onResolve({ filter: /^cloudflare:/ }, (args) => ({
                    path: args.path,
                    namespace: 'cloudflare-builtins',
                }));
                build.onLoad({ filter: /.*/, namespace: 'cloudflare-builtins' }, () => ({
                    contents: 'export default {};',
                    loader: 'js',
                }));
            },
        }],
        logLevel: 'silent',
    });
    return import(pathToFileURL(outfile).href);
}

function request(path, { method = 'GET', json, userToken, addressToken } = {}) {
    const headers = new Headers();
    if (json !== undefined) headers.set('content-type', 'application/json');
    if (userToken) headers.set('x-user-token', userToken);
    if (addressToken) headers.set('authorization', `Bearer ${addressToken}`);
    return new Request(`http://localhost${path}`, {
        method,
        headers,
        body: json !== undefined ? JSON.stringify(json) : undefined,
    });
}

test('concurrent address create cannot take a mailbox during transfer', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'address-transfer-'));
    const file = join(dir, 'db.sqlite');
    const harness = createD1Harness(file);
    const schema = readFileSync(new URL('../../db/schema.sql', import.meta.url), 'utf8');
    harness.owner.exec(schema);
    harness.owner.prepare(
        'INSERT INTO users (user_email, password) VALUES (?, ?)'
    ).run(OWNER_EMAIL, OWNER_PASSWORD);
    harness.owner.prepare(
        'INSERT INTO users (user_email, password) VALUES (?, ?)'
    ).run(TARGET_EMAIL, TARGET_PASSWORD);
    const ownerId = harness.owner.prepare(
        'SELECT id FROM users WHERE user_email = ?'
    ).get(OWNER_EMAIL).id;
    const targetId = harness.owner.prepare(
        'SELECT id FROM users WHERE user_email = ?'
    ).get(TARGET_EMAIL).id;

    const { default: worker } = await loadApp();
    const env = {
        DB: harness.db,
        JWT_SECRET,
        PREFIX: 'tmp',
        DOMAINS: [DOMAIN, 'xxx.xxx2'],
        DEFAULT_DOMAINS: [DOMAIN, 'xxx.xxx2'],
        ENABLE_USER_CREATE_EMAIL: true,
        ENABLE_USER_DELETE_EMAIL: true,
        BLACK_LIST: '',
    };

    const call = (role, path, options) => harness.session.run(role, () => worker.fetch(request(path, options), env));

    const settingsResponse = await call('attacker', '/open_api/settings');
    assert.equal(settingsResponse.status, 200);
    const settings = await settingsResponse.json();
    assert.equal(settings.enableUserCreateEmail, true);
    assert.equal(settings.disableAnonymousUserCreateEmail, false);
    assert.ok(settings.prefix);
    assert.ok(settings.domains.includes(DOMAIN));

    const ownerLogin = await call('owner', '/user_api/login', {
        method: 'POST',
        json: { email: OWNER_EMAIL, password: OWNER_PASSWORD },
    });
    assert.equal(ownerLogin.status, 200, redact(await ownerLogin.clone().text()));
    const ownerToken = (await ownerLogin.json()).jwt;
    const targetLogin = await call('owner', '/user_api/login', {
        method: 'POST',
        json: { email: TARGET_EMAIL, password: TARGET_PASSWORD },
    });
    assert.equal(targetLogin.status, 200, redact(await targetLogin.clone().text()));
    const targetToken = (await targetLogin.json()).jwt;

    const createdResponse = await call('attacker', '/api/new_address', {
        method: 'POST',
        json: { name: 'victim', domain: DOMAIN },
    });
    assert.equal(createdResponse.status, 200, redact(await createdResponse.clone().text()));
    const created = await createdResponse.json();
    const address = created.address;
    const localPart = address.slice(0, address.lastIndexOf('@'));
    const addressDomain = address.slice(address.lastIndexOf('@') + 1);
    assert.equal(addressDomain, DOMAIN);
    assert.ok(localPart.startsWith(settings.prefix));
    const requestedName = localPart.slice(settings.prefix.length);

    const duplicate = await call('attacker', '/api/new_address', {
        method: 'POST',
        json: { name: requestedName, domain: addressDomain },
    });
    assert.notEqual(duplicate.status, 200);

    const bound = await call('owner', '/user_api/bind_address', {
        method: 'POST',
        userToken: ownerToken,
        addressToken: created.jwt,
    });
    assert.equal(bound.status, 200, redact(await bound.clone().text()));

    const raw = [
        `From: sender@example.com`,
        `To: ${address}`,
        'Subject: verify',
        'Message-ID: <prior-owner@example.com>',
        '',
        INBOX_MARKER,
    ].join('\r\n');
    await harness.session.run('owner', () => worker.email({
        from: 'sender@example.com',
        to: address,
        raw,
        rawSize: raw.length,
        headers: new Headers({ 'Message-ID': '<prior-owner@example.com>' }),
        setReject(reason) {
            throw new Error(`mail rejected: ${reason}`);
        },
        async forward() {},
    }, env));
    const stored = harness.owner.prepare(
        'SELECT id, raw FROM raw_mails WHERE address = ?'
    ).get(address);
    assert.ok(stored, 'inbound mail was not stored for the address name');
    assert.ok(String(stored.raw).includes(INBOX_MARKER));

    const addressId = harness.owner.prepare(
        'SELECT id FROM address WHERE name = ?'
    ).get(address).id;

    let attackerStatus = 0;
    let attackerBody = '';
    harness.state.watchName = address;
    harness.state.onGap = async () => {
        const response = await worker.fetch(request('/api/new_address', {
            method: 'POST',
            json: { name: requestedName, domain: addressDomain },
        }), env);
        attackerStatus = response.status;
        attackerBody = await response.text();
    };

    const transfer = await call('owner', '/user_api/transfer_address', {
        method: 'POST',
        userToken: ownerToken,
        json: { address_id: addressId, target_user_email: TARGET_EMAIL },
    });
    const transferText = await transfer.text();

    let attackerReadMarker = false;
    if (attackerStatus === 200) {
        const createdDuringGap = JSON.parse(attackerBody);
        const list = await call('attacker', '/api/mails?limit=10&offset=0', {
            addressToken: createdDuringGap.jwt,
        });
        const listText = await list.text();
        attackerReadMarker = listText.includes(INBOX_MARKER);
        if (!attackerReadMarker) {
            const single = await call('attacker', `/api/mail/${stored.id}`, {
                addressToken: createdDuringGap.jwt,
            });
            attackerReadMarker = (await single.text()).includes(INBOX_MARKER);
        }
    }

    const ownerRow = harness.owner.prepare(
        `SELECT ua.user_id AS user_id
         FROM address a
         JOIN users_address ua ON ua.address_id = a.id
         WHERE a.name = ?`
    ).get(address);

    let targetReadMarker = false;
    if (ownerRow?.user_id === targetId) {
        const boundId = harness.owner.prepare(
            'SELECT id FROM address WHERE name = ?'
        ).get(address).id;
        const jwtResponse = await call('owner', `/user_api/bind_address_jwt/${boundId}`, {
            userToken: targetToken,
        });
        if (jwtResponse.status === 200) {
            const mailbox = await jwtResponse.json();
            const list = await call('owner', '/api/mails?limit=10&offset=0', {
                addressToken: mailbox.jwt,
            });
            const listText = await list.text();
            targetReadMarker = listText.includes(INBOX_MARKER);
            if (targetReadMarker) {
                const single = await call('owner', `/api/mail/${stored.id}`, {
                    addressToken: mailbox.jwt,
                });
                targetReadMarker = (await single.text()).includes(INBOX_MARKER);
            }
        }
    }

    const failures = [];
    if (attackerReadMarker) {
        failures.push('a create request between the transfer delete and insert read mail stored for the previous owner');
    }
    if (transfer.status !== 200) {
        failures.push(`transfer did not succeed (${transfer.status}): ${redact(transferText)}`);
    }
    if (ownerRow?.user_id !== targetId) {
        failures.push(`address name is not bound to the target user (bound user id ${ownerRow?.user_id ?? 'none'})`);
    }
    if (!targetReadMarker) {
        failures.push('the intended recipient could not read the message stored before the transfer');
    }
    assert.deepEqual(failures, []);
});
