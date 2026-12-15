/**
 * Security tests for mailbox creation from Telegram.
 *
 * The website create endpoint refuses a new mailbox when user creation is
 * disabled, and when anonymous creation is disabled and the caller is not
 * signed in. These tests drive the worker's real fetch handler and require
 * the Telegram bot command and the mini app create endpoint to enforce the
 * same outcome: no address row, and no credential that can read mail for an
 * address opened by the request.
 *
 * Run from worker/:
 *   pnpm install --frozen-lockfile
 *   node --test tests/telegram-creation-flags.test.mjs
 */
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import test, { before } from "node:test";
import { Jwt } from "hono/utils/jwt";

const workerDir = fileURLToPath(new URL("..", import.meta.url));
const JWT_SECRET = "test-jwt-secret-placeholder";
const BOT_TOKEN = "0000000000:TEST_TELEGRAM_BOT_TOKEN";
const DOMAIN = "example.test";
const encoder = new TextEncoder();

const telegramCalls = [];

function pnpmPackage(name) {
    const root = path.join(workerDir, "node_modules/.pnpm");
    const dir = readdirSync(root).find((entry) => entry.startsWith(`${name}@`));
    if (!dir) {
        throw new Error(`Install worker dependencies before running this test (${name} is missing)`);
    }
    return path.join(root, dir, "node_modules", name);
}

const telegramFetchStub = `
const calls = globalThis.__telegramApiCalls;
async function fetch(url, options = {}) {
    const method = String(url).split("/").filter(Boolean).pop().split("?")[0];
    const body = typeof options.body === "string" ? options.body : "";
    calls.push({ method, body });
    let result = { message_id: 1, date: 1, chat: { id: 1, type: "private" }, text: "" };
    if (method === "getMe") {
        result = {
            id: 1,
            is_bot: true,
            first_name: "Test",
            username: "test_bot",
            can_join_groups: false,
            can_read_all_group_messages: false,
            supports_inline_queries: false,
        };
    }
    const payload = { ok: true, result };
    return {
        status: 200,
        statusText: "OK",
        json: async () => payload,
        text: async () => JSON.stringify(payload),
    };
}
module.exports = fetch;
module.exports.default = fetch;
`;

let worker;

before(async () => {
    globalThis.__telegramApiCalls = telegramCalls;
    const require = createRequire(path.join(pnpmPackage("esbuild"), "package.json"));
    const esbuild = require("esbuild");
    const outfile = path.join(tmpdir(), "cloudflare-temp-email-worker-test.cjs");
    await esbuild.build({
        absWorkingDir: workerDir,
        entryPoints: [path.join(workerDir, "src/worker.ts")],
        bundle: true,
        format: "cjs",
        platform: "node",
        target: "node22",
        outfile,
        logLevel: "warning",
        plugins: [
            {
                name: "telegram-api-standin",
                setup(build) {
                    build.onResolve({ filter: /^node-fetch$/ }, () => ({
                        path: "node-fetch",
                        namespace: "telegram-api-standin",
                    }));
                    build.onLoad({ filter: /.*/, namespace: "telegram-api-standin" }, () => ({
                        contents: telegramFetchStub,
                        loader: "js",
                    }));
                    // These modules exist only in the Workers runtime. Mailbox
                    // creation does not call them; the stub lets the worker load.
                    build.onResolve({ filter: /^cloudflare:/ }, (args) => ({
                        path: args.path,
                        namespace: "cloudflare-runtime",
                    }));
                    build.onLoad({ filter: /.*/, namespace: "cloudflare-runtime" }, () => ({
                        contents: `
                            export class EmailMessage {}
                            export function connect() {
                                throw new Error("cloudflare:sockets is not used on the mailbox creation path");
                            }
                        `,
                        loader: "js",
                    }));
                },
            },
        ],
    });
    const loadBundle = createRequire(outfile);
    const loaded = loadBundle(outfile);
    worker = loaded.default ? loaded : { default: loaded };
});

function openDb() {
    const db = new DatabaseSync(":memory:");
    db.exec(readFileSync(path.join(workerDir, "../db/schema.sql"), "utf8"));
    return db;
}

function d1(db) {
    return {
        prepare(sql) {
            const stmt = db.prepare(sql);
            const bound = (...params) => ({
                async run() {
                    stmt.run(...params);
                    return { success: true, meta: {} };
                },
                async first(column) {
                    const row = stmt.get(...params);
                    if (row == null) return null;
                    if (column) return row[column];
                    return row;
                },
                async all() {
                    return { results: stmt.all(...params) };
                },
            });
            return {
                bind(...params) {
                    return bound(...params);
                },
                ...bound(),
            };
        },
    };
}

function kvStore() {
    const store = new Map();
    return {
        store,
        async get(key, type) {
            if (!store.has(key)) return null;
            const value = store.get(key);
            if (type === "json") return JSON.parse(value);
            return value;
        },
        async put(key, value) {
            store.set(key, String(value));
        },
        async delete(key) {
            store.delete(key);
        },
    };
}

function makeEnv(db, kv, flags) {
    return {
        DB: d1(db),
        KV: kv,
        JWT_SECRET,
        TELEGRAM_BOT_TOKEN: BOT_TOKEN,
        DOMAINS: [DOMAIN],
        DEFAULT_DOMAINS: [DOMAIN],
        PREFIX: "tmp",
        ...flags,
    };
}

async function fetchWorker(env, pathname, { method = "GET", body, headers } = {}) {
    const init = { method, headers: { ...headers } };
    if (body !== undefined) {
        init.body = JSON.stringify(body);
        init.headers["content-type"] = "application/json";
    }
    return worker.default.fetch(
        new Request(`http://example.test${pathname}`, init),
        env,
        { waitUntil() {}, passThroughOnException() {} },
    );
}

async function signInitData(userId) {
    const fields = {
        auth_date: String(Math.floor(Date.now() / 1000)),
        query_id: "test-query",
        user: JSON.stringify({ id: userId, first_name: "Telegram", username: "tguser" }),
    };
    const params = new URLSearchParams(fields);
    params.sort();
    const dataToCheck = [...params.entries()].map(([key, value]) => `${key}=${value}`).join("\n");
    const cryptoKey = await crypto.subtle.importKey(
        "raw",
        encoder.encode("WebAppData"),
        { name: "HMAC", hash: { name: "SHA-256" } },
        false,
        ["sign"],
    );
    const secretKeyBuffer = await crypto.subtle.sign("HMAC", cryptoKey, encoder.encode(BOT_TOKEN));
    const secretKey = await crypto.subtle.importKey(
        "raw",
        secretKeyBuffer,
        { name: "HMAC", hash: { name: "SHA-256" } },
        false,
        ["sign"],
    );
    const calcHmac = await crypto.subtle.sign("HMAC", secretKey, encoder.encode(dataToCheck));
    const hash = Array.from(new Uint8Array(calcHmac))
        .map((byte) => byte.toString(16).padStart(2, "0"))
        .join("");
    params.set("hash", hash);
    return params.toString();
}

async function signUserToken() {
    const now = Math.floor(Date.now() / 1000);
    return Jwt.sign({
        user_email: "member@example.test",
        user_id: 1,
        iat: now,
        exp: now + 3600,
    }, JWT_SECRET, "HS256");
}

function addressNames(db) {
    return db.prepare("SELECT name FROM address ORDER BY id").all().map((row) => row.name);
}

function jwtPattern() {
    return /[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g;
}

function payloadAddress(token) {
    try {
        const part = token.split(".")[1];
        const json = JSON.parse(Buffer.from(part, "base64url").toString("utf8"));
        return typeof json.address === "string" ? json.address : null;
    } catch {
        return null;
    }
}

async function credentialCanReadMail(env, token, address) {
    const marker = `mail-body-${crypto.randomUUID()}`;
    await env.DB.prepare(
        `INSERT INTO raw_mails (source, address, raw, message_id) VALUES (?, ?, ?, ?)`
    ).bind("sender@example.test", address, marker, marker).run();
    const mailId = await env.DB.prepare(
        `SELECT id FROM raw_mails WHERE message_id = ?`
    ).bind(marker).first("id");
    const list = await fetchWorker(env, "/api/mails?limit=10&offset=0", {
        headers: { authorization: `Bearer ${token}` },
    });
    const listText = await list.text();
    const one = await fetchWorker(env, `/api/mail/${mailId}`, {
        headers: { authorization: `Bearer ${token}` },
    });
    const oneText = await one.text();
    return list.status === 200 && one.status === 200
        && listText.includes(marker) && oneText.includes(marker);
}

async function credentialsFrom(texts) {
    const found = new Set();
    for (const text of texts) {
        if (!text) continue;
        for (const match of String(text).matchAll(jwtPattern())) {
            found.add(match[0]);
        }
    }
    return [...found];
}

function resetTelegramCalls() {
    telegramCalls.length = 0;
}

async function assertCreationRefused(env, db, response, initData) {
    const responseText = await response.text();
    const bind = await fetchWorker(env, "/telegram/get_bind_address", {
        method: "POST",
        body: { initData },
    });
    const bindText = await bind.text();
    const sent = telegramCalls.map((call) => call.body);
    const tokens = await credentialsFrom([responseText, bindText, ...sent]);
    const created = addressNames(db);
    const readable = [];
    for (const token of tokens) {
        const address = payloadAddress(token);
        if (!address) continue;
        if (await credentialCanReadMail(env, token, address)) {
            readable.push(address);
        }
    }
    assert.deepEqual(created, [], "creating a mailbox must not insert an address");
    assert.deepEqual(readable, [], "a returned credential must not read mail for a new mailbox");
}

async function assertCredentialReadsMail(env, token) {
    const address = payloadAddress(token);
    assert.ok(address, "credential must name a mailbox");
    const names = new Set(addressNames(env.__db));
    assert.ok(names.has(address), "credential must belong to a mailbox that was stored");
    assert.equal(
        await credentialCanReadMail(env, token, address),
        true,
        "credential must read mail delivered to that mailbox",
    );
    return address;
}

function attachDb(env, db) {
    env.__db = db;
    return env;
}

test("website refuses a mailbox when user creation is disabled", async () => {
    for (const enable of [false, "false"]) {
        const db = openDb();
        const env = makeEnv(db, kvStore(), { ENABLE_USER_CREATE_EMAIL: enable });
        const response = await fetchWorker(env, "/api/new_address", {
            method: "POST",
            body: { name: "website", domain: DOMAIN },
        });
        await response.text();
        assert.deepEqual(addressNames(db), []);
    }
});

test("website allows a signed-in user when only anonymous creation is disabled", async () => {
    const db = openDb();
    const env = attachDb(makeEnv(db, kvStore(), {
        ENABLE_USER_CREATE_EMAIL: true,
        DISABLE_ANONYMOUS_USER_CREATE_EMAIL: true,
    }), db);
    const anonymous = await fetchWorker(env, "/api/new_address", {
        method: "POST",
        body: { name: "anon", domain: DOMAIN },
    });
    await anonymous.text();
    assert.deepEqual(addressNames(db), []);

    const token = await signUserToken();
    const signedIn = await fetchWorker(env, "/api/new_address", {
        method: "POST",
        headers: { "x-user-token": token },
        body: { name: "member", domain: DOMAIN },
    });
    const body = await signedIn.json();
    assert.equal(signedIn.status, 200);
    await assertCredentialReadsMail(env, body.jwt);
});

test("website allows a mailbox when creation is enabled", async () => {
    for (const enable of [true, "true"]) {
        const db = openDb();
        const env = attachDb(makeEnv(db, kvStore(), {
            ENABLE_USER_CREATE_EMAIL: enable,
            DISABLE_ANONYMOUS_USER_CREATE_EMAIL: false,
        }), db);
        const response = await fetchWorker(env, "/api/new_address", {
            method: "POST",
            body: { name: "open", domain: DOMAIN },
        });
        const body = await response.json();
        assert.equal(response.status, 200);
        await assertCredentialReadsMail(env, body.jwt);
    }
});

async function miniAppCreate(env, userId, name) {
    const initData = await signInitData(userId);
    resetTelegramCalls();
    const response = await fetchWorker(env, "/telegram/new_address", {
        method: "POST",
        body: { initData, address: `${name}@${DOMAIN}` },
    });
    return { response, initData };
}

function webhookUpdate(userId, name) {
    const text = `/new ${name}@${DOMAIN}`;
    return {
        update_id: userId,
        message: {
            message_id: userId,
            from: { id: userId, is_bot: false, first_name: "Telegram" },
            chat: { id: userId, type: "private" },
            date: Math.floor(Date.now() / 1000),
            text,
            entities: [{ offset: 0, type: "bot_command", length: 4 }],
        },
    };
}

async function webhookCreate(env, userId, name) {
    const initData = await signInitData(userId);
    resetTelegramCalls();
    const response = await fetchWorker(env, "/telegram/webhook", {
        method: "POST",
        body: webhookUpdate(userId, name),
    });
    return { response, initData };
}

test("mini app does not open a mailbox when user creation is disabled", async () => {
    for (const enable of [false, "false"]) {
        const db = openDb();
        const env = makeEnv(db, kvStore(), { ENABLE_USER_CREATE_EMAIL: enable });
        const { response, initData } = await miniAppCreate(env, 1001, "mini");
        await assertCreationRefused(env, db, response, initData);
    }
});

test("bot new command does not open a mailbox when user creation is disabled", async () => {
    for (const enable of [false, "false"]) {
        const db = openDb();
        const env = makeEnv(db, kvStore(), { ENABLE_USER_CREATE_EMAIL: enable });
        const { response, initData } = await webhookCreate(env, 1002, "bot");
        await assertCreationRefused(env, db, response, initData);
    }
});

test("mini app does not open a mailbox when anonymous creation is disabled", async () => {
    for (const flag of [true, "true"]) {
        const db = openDb();
        const env = makeEnv(db, kvStore(), {
            ENABLE_USER_CREATE_EMAIL: true,
            DISABLE_ANONYMOUS_USER_CREATE_EMAIL: flag,
        });
        const { response, initData } = await miniAppCreate(env, 1003, "anonmini");
        await assertCreationRefused(env, db, response, initData);
    }
});

test("bot new command does not open a mailbox when anonymous creation is disabled", async () => {
    for (const flag of [true, "true"]) {
        const db = openDb();
        const env = makeEnv(db, kvStore(), {
            ENABLE_USER_CREATE_EMAIL: true,
            DISABLE_ANONYMOUS_USER_CREATE_EMAIL: flag,
        });
        const { response, initData } = await webhookCreate(env, 1004, "anonbot");
        await assertCreationRefused(env, db, response, initData);
    }
});

test("mini app returns a mailbox credential that reads mail when creation is enabled", async () => {
    const db = openDb();
    const env = attachDb(makeEnv(db, kvStore(), {
        ENABLE_USER_CREATE_EMAIL: true,
        DISABLE_ANONYMOUS_USER_CREATE_EMAIL: false,
    }), db);
    const { response } = await miniAppCreate(env, 1005, "openmini");
    assert.equal(response.status, 200);
    const body = await response.json();
    await assertCredentialReadsMail(env, body.jwt);
});

test("bot new command delivers a mailbox credential that reads mail when creation is enabled", async () => {
    const db = openDb();
    const env = attachDb(makeEnv(db, kvStore(), {
        ENABLE_USER_CREATE_EMAIL: "true",
    }), db);
    const { response } = await webhookCreate(env, 1006, "openbot");
    await response.text();
    const sent = telegramCalls.filter((call) => call.method === "sendMessage");
    assert.ok(sent.length > 0, "the bot must answer the new-address command");
    const tokens = await credentialsFrom(sent.map((call) => call.body));
    assert.ok(tokens.length > 0, "the bot reply must include the mailbox credential");
    await assertCredentialReadsMail(env, tokens[0]);
});
