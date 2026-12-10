/**
 * Account takeover when an admin delete reuses the deleted user's numeric id.
 *
 * These tests call the worker's HTTP routes on a local D1 database. They fail
 * while a deleted account's role or passkey is still honored for whoever is
 * later given that id. They pass once that account cannot receive the role or
 * sign in with the deleted account's passkey.
 *
 * Run from worker/:
 *   node --test tests/reused_user_id_account_takeover.test.mjs
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createRequire } from "node:module";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const require = createRequire(import.meta.url);
const wranglerDir = path.dirname(require.resolve("wrangler/package.json"));
const requireFromWrangler = createRequire(path.join(wranglerDir, "package.json"));
const { isoBase64URL, isoCBOR } = await import("@simplewebauthn/server/helpers");

const { Miniflare } = await import(
    pathToFileURL(requireFromWrangler.resolve("miniflare")).href
);

const HERE = path.dirname(fileURLToPath(import.meta.url));
const WORKER_DIR = path.resolve(HERE, "..");
const ORIGIN = "https://example.test";
const RP_ID = "example.test";
const PASSWORD = "placeholder-user-password";
const ADMIN_AUTH = "placeholder-admin-auth";
const MAIL_MARKER = "mailbox-body-for-the-account-created-after-deletion";
const ADMIN_ROLE = "admin";

let mf;
let oauthUserEmail = "";

function adminHeaders(extra = {}) {
    return {
        "content-type": "application/json",
        "x-admin-auth": ADMIN_AUTH,
        ...extra,
    };
}

function bundleWorker() {
    const directory = mkdtempSync(path.join(tmpdir(), "reused-user-id-"));
    const configPath = path.join(directory, "wrangler.toml");
    const outdir = path.join(directory, "bundle");
    writeFileSync(configPath, `
name = "cloudflare_temp_email"
main = "${path.join(WORKER_DIR, "src/worker.ts")}"
compatibility_date = "2025-04-01"
compatibility_flags = [ "nodejs_compat" ]
`);
    const result = spawnSync(process.execPath, [
        require.resolve("wrangler/bin/wrangler.js"),
        "deploy",
        "--dry-run",
        "--outdir",
        outdir,
        "--config",
        configPath,
        "--minify",
        "false",
    ], {
        cwd: WORKER_DIR,
        encoding: "utf8",
        env: { ...process.env, WRANGLER_SEND_METRICS: "false" },
    });
    if (result.status !== 0) {
        throw new Error(result.stderr || result.stdout || "wrangler bundle failed");
    }
    return { outfile: path.join(outdir, "worker.js"), directory: outdir };
}

async function dispatch(pathname, { method = "GET", headers = {}, body } = {}) {
    const response = await mf.dispatchFetch(`${ORIGIN}${pathname}`, {
        method,
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await response.text();
    let json = null;
    try {
        json = JSON.parse(text);
    } catch {
        json = null;
    }
    return { status: response.status, text, json };
}

async function resetDatabase() {
    const initialized = await dispatch("/admin/db_initialize", {
        method: "POST",
        headers: adminHeaders(),
    });
    assert.equal(initialized.status, 200, initialized.text);
    const db = await mf.getD1Database("DB");
    await db.exec(`
        DELETE FROM raw_mails;
        DELETE FROM users_address;
        DELETE FROM address;
        DELETE FROM user_roles;
        DELETE FROM user_passkeys;
        DELETE FROM users;
        DELETE FROM settings;
    `);
}

async function saveUserSettings(settings) {
    const saved = await dispatch("/admin/user_settings", {
        method: "POST",
        headers: adminHeaders(),
        body: {
            enable: true,
            enableMailVerify: false,
            maxAddressCount: 5,
            ...settings,
        },
    });
    assert.equal(saved.status, 200, saved.text);
}

async function registerUser(email, { code } = {}) {
    const registered = await dispatch("/user_api/register", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: { email, password: PASSWORD, code },
    });
    assert.equal(registered.status, 200, registered.text);
}

async function login(email) {
    const loggedIn = await dispatch("/user_api/login", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: { email, password: PASSWORD },
    });
    assert.equal(loggedIn.status, 200, loggedIn.text);
    assert.ok(loggedIn.json?.jwt);
    return loggedIn.json.jwt;
}

async function listUsers() {
    const listed = await dispatch("/admin/users?limit=20&offset=0", {
        headers: adminHeaders(),
    });
    assert.equal(listed.status, 200, listed.text);
    return listed.json.results;
}

async function userByEmail(email) {
    const user = (await listUsers()).find((row) => row.user_email === email);
    assert.ok(user, `missing user ${email}`);
    return user;
}

async function assignRole(userId, roleText) {
    const updated = await dispatch("/admin/user_roles", {
        method: "POST",
        headers: adminHeaders(),
        body: { user_id: userId, role_text: roleText },
    });
    assert.equal(updated.status, 200, updated.text);
}

async function deleteUser(userId) {
    const deleted = await dispatch(`/admin/users/${userId}`, {
        method: "DELETE",
        headers: adminHeaders(),
    });
    assert.equal(deleted.status, 200, deleted.text);
}

async function settingsFor(userToken) {
    const settings = await dispatch("/user_api/settings", {
        headers: { "x-user-token": userToken },
    });
    assert.equal(settings.status, 200, settings.text);
    return settings.json;
}

async function adminUsersWithAccessToken(accessToken) {
    return dispatch("/admin/users?limit=20&offset=0", {
        headers: {
            "x-user-access-token": accessToken,
        },
    });
}

function assertNoAdminInheritance(userRow, settings, adminResponse) {
    assert.equal(adminResponse.status, 401, adminResponse.text);
    assert.equal(settings.is_admin, false);
    assert.notEqual(settings.user_role?.role, ADMIN_ROLE);
    assert.notEqual(
        userRow.role_text,
        ADMIN_ROLE,
        "deleted account role is still attached to this user id",
    );
}

async function deleteNewestAdminAndRegisterNext({
    keepOlderUser = false,
    registerNext,
    nextEmail,
}) {
    await resetDatabase();
    await saveUserSettings({ enable: true, enableMailVerify: false });
    if (keepOlderUser) {
        await registerUser("older@example.test");
    }
    await registerUser("victim@example.test");
    const victim = await userByEmail("victim@example.test");
    await assignRole(victim.id, ADMIN_ROLE);
    const beforeDelete = await settingsFor(await login("victim@example.test"));
    assert.equal(beforeDelete.is_admin, true);

    await deleteUser(victim.id);
    const gone = (await listUsers()).find((row) => row.user_email === "victim@example.test");
    assert.equal(gone, undefined);

    const registeredToken = await registerNext();
    const next = await userByEmail(nextEmail);
    const settings = await settingsFor(registeredToken || await login(nextEmail));
    const adminResponse = settings.access_token
        ? await adminUsersWithAccessToken(settings.access_token)
        : { status: 401, text: "" };
    assertNoAdminInheritance(next, settings, adminResponse);
}

function concatBytes(parts) {
    const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
    let offset = 0;
    for (const part of parts) {
        out.set(part, offset);
        offset += part.length;
    }
    return out;
}

function derInteger(bytes) {
    let start = 0;
    while (start < bytes.length - 1 && bytes[start] === 0) start += 1;
    let value = bytes.subarray(start);
    if (value[0] & 0x80) {
        const padded = new Uint8Array(value.length + 1);
        padded.set(value, 1);
        value = padded;
    }
    const encoded = new Uint8Array(2 + value.length);
    encoded[0] = 0x02;
    encoded[1] = value.length;
    encoded.set(value, 2);
    return encoded;
}

function rawEcdsaToDer(raw) {
    const signature = new Uint8Array(raw);
    const r = derInteger(signature.slice(0, 32));
    const s = derInteger(signature.slice(32));
    const body = concatBytes([r, s]);
    assert.ok(body.length < 128);
    return concatBytes([new Uint8Array([0x30, body.length]), body]);
}

async function sha256(bytes) {
    const digest = await crypto.subtle.digest("SHA-256", bytes);
    return new Uint8Array(digest);
}

function jwtFromIssuedChallenge(challenge) {
    return new TextDecoder().decode(isoBase64URL.toBuffer(challenge));
}

async function authenticatorData({ includeCredential, credentialId, publicKeyCose, counter }) {
    const rpIdHash = await sha256(new TextEncoder().encode(RP_ID));
    const flags = includeCredential ? 0x45 : 0x05;
    const counterBytes = new Uint8Array(4);
    new DataView(counterBytes.buffer).setUint32(0, counter, false);
    const parts = [rpIdHash, new Uint8Array([flags]), counterBytes];
    if (includeCredential) {
        const idLength = new Uint8Array(2);
        new DataView(idLength.buffer).setUint16(0, credentialId.length, false);
        parts.push(new Uint8Array(16), idLength, credentialId, publicKeyCose);
    }
    return concatBytes(parts);
}

async function signedCredential({
    privateKey,
    credentialId,
    publicKeyCose,
    challenge,
    type,
    includeCredential,
    counter,
}) {
    const clientData = {
        type,
        challenge: Buffer.from(jwtFromIssuedChallenge(challenge), "utf8").toString("base64"),
        origin: ORIGIN,
        crossOrigin: false,
    };
    const clientDataJSON = new TextEncoder().encode(JSON.stringify(clientData));
    const authData = await authenticatorData({
        includeCredential,
        credentialId,
        publicKeyCose,
        counter,
    });
    const signatureRaw = await crypto.subtle.sign(
        { name: "ECDSA", hash: "SHA-256" },
        privateKey,
        concatBytes([authData, await sha256(clientDataJSON)]),
    );
    const credentialIdText = isoBase64URL.fromBuffer(credentialId);
    return {
        id: credentialIdText,
        rawId: credentialIdText,
        type: "public-key",
        response: {
            clientDataJSON: isoBase64URL.fromBuffer(clientDataJSON),
            authenticatorData: isoBase64URL.fromBuffer(authData),
            signature: isoBase64URL.fromBuffer(rawEcdsaToDer(signatureRaw)),
            attestationObject: includeCredential
                ? isoBase64URL.fromBuffer(isoCBOR.encode(new Map([
                    ["fmt", "none"],
                    ["attStmt", new Map()],
                    ["authData", authData],
                ])))
                : undefined,
            transports: ["internal"],
        },
    };
}

async function createPasskey(userToken) {
    const keyPair = await crypto.subtle.generateKey(
        { name: "ECDSA", namedCurve: "P-256" },
        true,
        ["sign"],
    );
    const jwk = await crypto.subtle.exportKey("jwk", keyPair.publicKey);
    const publicKeyCose = isoCBOR.encode(new Map([
        [1, 2],
        [3, -7],
        [-1, 1],
        [-2, isoBase64URL.toBuffer(jwk.x)],
        [-3, isoBase64URL.toBuffer(jwk.y)],
    ]));
    const credentialId = crypto.getRandomValues(new Uint8Array(16));
    const options = await dispatch("/user_api/passkey/register_request", {
        method: "POST",
        headers: {
            "content-type": "application/json",
            "x-user-token": userToken,
        },
        body: { domain: RP_ID },
    });
    assert.equal(options.status, 200, options.text);
    const credential = await signedCredential({
        privateKey: keyPair.privateKey,
        credentialId,
        publicKeyCose,
        challenge: options.json.challenge,
        type: "webauthn.create",
        includeCredential: true,
        counter: 0,
    });
    const registered = await dispatch("/user_api/passkey/register_response", {
        method: "POST",
        headers: {
            "content-type": "application/json",
            "x-user-token": userToken,
        },
        body: {
            credential,
            origin: ORIGIN,
            passkey_name: "placeholder-passkey",
        },
    });
    assert.equal(registered.status, 200, registered.text);
    assert.equal(registered.json?.success, true);
    return { privateKey: keyPair.privateKey, credentialId, publicKeyCose };
}

async function authenticatePasskey(passkey, counter) {
    const options = await dispatch("/user_api/passkey/authenticate_request", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: { domain: RP_ID },
    });
    assert.equal(options.status, 200, options.text);
    const credential = await signedCredential({
        privateKey: passkey.privateKey,
        credentialId: passkey.credentialId,
        publicKeyCose: passkey.publicKeyCose,
        challenge: options.json.challenge,
        type: "webauthn.get",
        includeCredential: false,
        counter,
    });
    return dispatch("/user_api/passkey/authenticate_response", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: { domain: RP_ID, credential, origin: ORIGIN },
    });
}

function emailFromUserToken(token) {
    const payload = token.split(".")[1];
    return JSON.parse(Buffer.from(payload, "base64url").toString()).user_email;
}

before(async () => {
    const bundled = bundleWorker();
    mf = new Miniflare({
        scriptPath: bundled.outfile,
        modules: true,
        modulesRoot: bundled.directory,
        compatibilityDate: "2025-04-01",
        compatibilityFlags: ["nodejs_compat"],
        d1Databases: ["DB"],
        d1Persist: path.join(bundled.directory, "d1"),
        kvNamespaces: ["KV"],
        bindings: {
            JWT_SECRET: "placeholder-jwt-secret",
            ADMIN_PASSWORDS: JSON.stringify([ADMIN_AUTH]),
            ADMIN_USER_ROLE: ADMIN_ROLE,
            USER_DEFAULT_ROLE: "member",
            USER_ROLES: JSON.stringify([
                { role: ADMIN_ROLE, domains: [RP_ID], prefix: "" },
                { role: "member", domains: [RP_ID], prefix: "m" },
            ]),
            DOMAINS: JSON.stringify([RP_ID]),
            DEFAULT_DOMAINS: JSON.stringify([RP_ID]),
            PREFIX: "tmp",
        },
        outboundService: async (request) => {
            const url = new URL(request.url);
            if (url.origin === "https://oauth.test" && url.pathname === "/token") {
                return new Response(JSON.stringify({
                    access_token: "placeholder-oauth-access-token",
                    token_type: "Bearer",
                }), { headers: { "content-type": "application/json" } });
            }
            if (url.origin === "https://oauth.test" && url.pathname === "/userinfo") {
                return new Response(JSON.stringify({ email: oauthUserEmail }), {
                    headers: { "content-type": "application/json" },
                });
            }
            return new Response("outbound blocked in test", { status: 599 });
        },
    });
    await mf.ready;
});

after(async () => {
    await mf?.dispose();
});

test("password registration reuses the only deleted admin id", async () => {
    await deleteNewestAdminAndRegisterNext({
        nextEmail: "next@example.test",
        registerNext: () => registerUser("next@example.test"),
    });
});

test("password registration reuses the newest deleted admin id when older users remain", async () => {
    await deleteNewestAdminAndRegisterNext({
        keepOlderUser: true,
        nextEmail: "next@example.test",
        registerNext: () => registerUser("next@example.test"),
    });
});

test("mail verification registration keeps the deleted admin role", async () => {
    await deleteNewestAdminAndRegisterNext({
        nextEmail: "verified-next@example.test",
        registerNext: async () => {
            await saveUserSettings({
                enable: true,
                enableMailVerify: true,
                verifyMailSender: "verify@example.test",
            });
            const kv = await mf.getKVNamespace("KV");
            await kv.put("temp-mail:verified-next@example.test", "000000");
            await registerUser("verified-next@example.test", { code: "000000" });
        },
    });
});

test("oauth registration reuses the deleted admin id", async () => {
    await deleteNewestAdminAndRegisterNext({
        nextEmail: "oauth-next@example.test",
        registerNext: async () => {
            const saved = await dispatch("/admin/user_oauth2_settings", {
                method: "POST",
                headers: adminHeaders(),
                body: [{
                    name: "placeholder-idp",
                    clientID: "placeholder-oauth-client",
                    clientSecret: "placeholder-oauth-client-secret",
                    authorizationURL: "https://oauth.test/authorize",
                    accessTokenURL: "https://oauth.test/token",
                    accessTokenFormat: "json",
                    userInfoURL: "https://oauth.test/userinfo",
                    redirectURL: "https://example.test/callback",
                    userEmailKey: "email",
                    scope: "email",
                }],
            });
            assert.equal(saved.status, 200, saved.text);
            oauthUserEmail = "oauth-next@example.test";
            const loggedIn = await dispatch("/user_api/oauth2/callback", {
                method: "POST",
                headers: { "content-type": "application/json" },
                body: {
                    clientID: "placeholder-oauth-client",
                    code: "placeholder-oauth-code",
                },
            });
            assert.equal(loggedIn.status, 200, loggedIn.text);
            return loggedIn.json.jwt;
        },
    });
});

test("admin-created account reuses the deleted admin id", async () => {
    await deleteNewestAdminAndRegisterNext({
        nextEmail: "created-next@example.test",
        registerNext: async () => {
            const created = await dispatch("/admin/users", {
                method: "POST",
                headers: adminHeaders(),
                body: {
                    email: "created-next@example.test",
                    password: PASSWORD,
                },
            });
            assert.equal(created.status, 200, created.text);
        },
    });
});

test("deleted account passkey signs in as the account that reused the id and reads its mailbox", async () => {
    await resetDatabase();
    await saveUserSettings({ enable: true, enableMailVerify: false });
    await registerUser("passkey-victim@example.test");
    const victim = await userByEmail("passkey-victim@example.test");
    const victimToken = await login("passkey-victim@example.test");
    const passkey = await createPasskey(victimToken);
    const beforeDelete = await authenticatePasskey(passkey, 1);
    assert.equal(beforeDelete.status, 200, beforeDelete.text);
    assert.equal(emailFromUserToken(beforeDelete.json.jwt), "passkey-victim@example.test");

    await deleteUser(victim.id);
    await registerUser("passkey-next@example.test");
    const next = await userByEmail("passkey-next@example.test");
    const createdAddress = await dispatch("/admin/new_address", {
        method: "POST",
        headers: adminHeaders(),
        body: { name: "nextbox", domain: RP_ID, enablePrefix: false },
    });
    assert.equal(createdAddress.status, 200, createdAddress.text);
    const addresses = await dispatch("/admin/address?limit=20&offset=0", {
        headers: adminHeaders(),
    });
    assert.equal(addresses.status, 200, addresses.text);
    const address = addresses.json.results.find((row) => row.name === createdAddress.json.address);
    assert.ok(address);
    const bound = await dispatch("/admin/users/bind_address", {
        method: "POST",
        headers: adminHeaders(),
        body: { user_id: next.id, address_id: address.id },
    });
    assert.equal(bound.status, 200, bound.text);
    const db = await mf.getD1Database("DB");
    await db.prepare(
        `INSERT INTO raw_mails (source, address, raw, message_id) VALUES (?, ?, ?, ?)`,
    ).bind(
        "sender@example.test",
        createdAddress.json.address,
        MAIL_MARKER,
        "placeholder-message-id",
    ).run();

    const takenOver = await authenticatePasskey(passkey, 2);
    if (takenOver.status === 200 && takenOver.json?.jwt) {
        const mails = await dispatch("/user_api/mails?limit=20&offset=0", {
            headers: { "x-user-token": takenOver.json.jwt },
        });
        assert.equal(mails.text.includes(MAIL_MARKER), false);
        assert.notEqual(emailFromUserToken(takenOver.json.jwt), "passkey-next@example.test");
    } else {
        assert.notEqual(takenOver.status, 200, takenOver.text);
    }
});
