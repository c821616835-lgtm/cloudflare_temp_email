/**
 * Security spec for the Telegram webhook.
 *
 * These tests fail while forged updates are accepted. They pass once both of
 * the following hold:
 *
 * 1. `/telegram/webhook` rejects the update unless the request carries header
 *    `X-Telegram-Bot-Api-Secret-Token` and that header equals the worker
 *    binding `TELEGRAM_WEBHOOK_SECRET`. The secret is not read from the JSON
 *    body. If the binding is unset, the webhook rejects every update and
 *    `POST /admin/telegram/init` does not register a webhook.
 * 2. A request that presents the right secret still does not read, list,
 *    bind, unbind, create, or delete a mailbox for a sender id, and does not
 *    send mailbox contents, unless `message.chat.id` is the same private chat
 *    as `message.from.id`. The chat id that receives a reply is that same id.
 *    Registering the webhook sends `secret_token` equal to
 *    `TELEGRAM_WEBHOOK_SECRET` to Telegram's setWebhook method.
 *
 * Run from worker/:
 *   NODE_OPTIONS='--import ./test/preload.mjs' pnpm dlx tsx --test test/telegram_webhook_auth.test.ts
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import https from "node:https";
import { EventEmitter } from "node:events";
import { Readable } from "node:stream";
import { after, before, describe, it } from "node:test";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";

import { Jwt } from "hono/utils/jwt";

import app from "../src/worker";
import { CONSTANTS } from "../src/constants";

const WEBHOOK_SECRET = "test-webhook-secret";
const BOT_TOKEN = "test-bot-token";
const JWT_SECRET = "test-jwt-secret";
const ADMIN_PASSWORD = "test-admin-password";
const SECRET_HEADER = "x-telegram-bot-api-secret-token";

const VICTIM_ID = 424242;
const ATTACKER_CHAT_ID = 767676;
const ADDRESS = "victim-box@example.test";
const OTHER_ADDRESS = "other-box@example.test";
const MAIL_MARKER = "mailbox-marker-reset-phrase";

type OutboundCall = {
    telegramMethod: string;
    body: string;
};

const outbound: OutboundCall[] = [];
const originalRequest = https.request;

function installTelegramStub(): void {
    // telegraf@4.16.3 calls node-fetch@2.7.0, which calls https.request at
    // worker/node_modules/.pnpm/node-fetch@2.7.0/node_modules/node-fetch/lib/index.js:1452
    // and writes the JSON body at index.js:652-655. The stub records that body
    // and returns Telegram's `{ ok: true, result }` shape so the handler finishes.
    https.request = function stubRequest(options: https.RequestOptions, callback?: (res: Readable) => void) {
        const request = new EventEmitter() as EventEmitter & {
            write: (chunk: Buffer | string) => boolean;
            end: (chunk?: Buffer | string) => void;
            abort: () => void;
            destroy: () => void;
            setTimeout: () => void;
            setHeader: () => void;
        };
        const chunks: Buffer[] = [];
        request.write = (chunk) => {
            chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
            return true;
        };
        request.end = (chunk) => {
            if (chunk) {
                chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
            }
            const path = typeof options.path === "string" ? options.path : "";
            const telegramMethod = path.split("/").filter(Boolean).pop() ?? "";
            outbound.push({
                telegramMethod,
                body: Buffer.concat(chunks).toString("utf8"),
            });
            const payload = JSON.stringify({
                ok: true,
                result: {
                    id: 9001,
                    is_bot: true,
                    first_name: "Test Bot",
                    username: "test_bot",
                    message_id: 1,
                },
            });
            const response = Readable.from([Buffer.from(payload)]);
            Object.assign(response, {
                statusCode: 200,
                statusMessage: "OK",
                headers: { "content-type": "application/json" },
            });
            if (callback) {
                callback(response);
            }
            request.emit("response", response);
        };
        request.abort = () => undefined;
        request.destroy = () => undefined;
        request.setTimeout = () => undefined;
        request.setHeader = () => undefined;
        return request as unknown as ReturnType<typeof https.request>;
    } as typeof https.request;
}

before(() => {
    installTelegramStub();
});

after(() => {
    https.request = originalRequest;
});

type MemoryKV = {
    store: Map<string, string>;
    get: (key: string, type?: "json" | "text") => Promise<unknown>;
    put: (key: string, value: string) => Promise<void>;
    delete: (key: string) => Promise<void>;
    snapshot: () => string;
};

function createKv(): MemoryKV {
    const store = new Map<string, string>();
    return {
        store,
        async get(key, type) {
            const value = store.get(key);
            if (value === undefined) {
                return null;
            }
            if (type === "json") {
                return JSON.parse(value);
            }
            return value;
        },
        async put(key, value) {
            store.set(key, value);
        },
        async delete(key) {
            store.delete(key);
        },
        snapshot() {
            return JSON.stringify([...store.entries()].sort(([a], [b]) => a.localeCompare(b)));
        },
    };
}

function createDb() {
    const db = new DatabaseSync(":memory:");
    const schemaPath = fileURLToPath(new URL("../../db/schema.sql", import.meta.url));
    db.exec(readFileSync(schemaPath, "utf8"));
    return {
        sqlite: db,
        prepare(sql: string) {
            const statement = db.prepare(sql);
            const execute = (params: unknown[]) => ({
                async first(column?: string) {
                    const row = statement.get(...(params as never[])) as Record<string, unknown> | undefined;
                    if (!row) {
                        return null;
                    }
                    if (column) {
                        return row[column] ?? null;
                    }
                    return row;
                },
                async run() {
                    statement.run(...(params as never[]));
                    return { success: true, meta: {} };
                },
                async all() {
                    return { success: true, results: statement.all(...(params as never[])) };
                },
            });
            return {
                bind(...params: unknown[]) {
                    return execute(params);
                },
                first(column?: string) {
                    return execute([]).first(column);
                },
                run() {
                    return execute([]).run();
                },
                all() {
                    return execute([]).all();
                },
            };
        },
    };
}

function baseEnv(kv: MemoryKV, db: ReturnType<typeof createDb>, extra: Record<string, unknown> = {}) {
    return {
        DB: db,
        KV: kv,
        JWT_SECRET,
        TELEGRAM_BOT_TOKEN: BOT_TOKEN,
        DOMAINS: ["example.test"],
        DEFAULT_LANG: "en",
        ADMIN_PASSWORDS: [ADMIN_PASSWORD],
        ...extra,
    };
}

const RAW_MAIL = [
    "From: Signup <notify@example.test>",
    "To: " + ADDRESS,
    "Subject: Account reset",
    "Content-Type: text/plain; charset=utf-8",
    "MIME-Version: 1.0",
    "",
    MAIL_MARKER,
    "",
].join("\r\n");

async function seedMailbox(env: ReturnType<typeof baseEnv>, kv: MemoryKV, db: ReturnType<typeof createDb>) {
    db.sqlite.prepare("INSERT INTO address(name) VALUES (?)").run(ADDRESS);
    const addressId = db.sqlite.prepare("SELECT id FROM address WHERE name = ?").get(ADDRESS) as { id: number };
    db.sqlite.prepare(
        "INSERT INTO raw_mails(message_id, source, address, raw) VALUES (?, ?, ?, ?)"
    ).run("msg-1", "test", ADDRESS, RAW_MAIL);
    const jwt = await Jwt.sign({ address: ADDRESS, address_id: addressId.id }, JWT_SECRET, "HS256");
    await kv.put(`${CONSTANTS.TG_KV_PREFIX}:${VICTIM_ID}`, JSON.stringify([jwt]));
    await kv.put(`${CONSTANTS.TG_KV_PREFIX}:${ADDRESS}`, String(VICTIM_ID));
    return { jwt, addressId: addressId.id };
}

function privateUpdate(text: string, command: string, fromId: number, chatId: number) {
    return {
        update_id: 1,
        message: {
            message_id: 1,
            date: 1_700_000_000,
            chat: { id: chatId, type: "private", first_name: "Chat" },
            from: { id: fromId, is_bot: false, first_name: "Sender" },
            text,
            entities: [{ type: "bot_command", offset: 0, length: command.length }],
        },
    };
}

function callbackUpdate(data: string, fromId: number, chatId: number) {
    return {
        update_id: 2,
        callback_query: {
            id: "callback-1",
            from: { id: fromId, is_bot: false, first_name: "Sender" },
            chat_instance: "instance-1",
            data,
            message: {
                message_id: 10,
                date: 1_700_000_000,
                chat: { id: chatId, type: "private", first_name: "Chat" },
                text: "previous",
            },
        },
    };
}

async function postWebhook(
    env: ReturnType<typeof baseEnv>,
    update: unknown,
    headers: Record<string, string> = {},
) {
    outbound.length = 0;
    const response = await app.fetch(new Request("https://mail.example.test/telegram/webhook", {
        method: "POST",
        headers: {
            "content-type": "application/json",
            ...headers,
        },
        body: JSON.stringify(update),
    }), env);
    const text = await response.text();
    return { status: response.status, text };
}

function leakedText(sample: string): boolean {
    return sample.includes(MAIL_MARKER)
        || sample.includes(ADDRESS)
        || sample.includes(OTHER_ADDRESS)
        || sample.includes("凭证");
}

function assertNoDisclosure(responseText: string): void {
    const blobs = [responseText, ...outbound.map((call) => call.body)];
    const leaked = blobs.filter(leakedText);
    assert.equal(
        leaked.length,
        0,
        `mailbox contents were disclosed: ${leaked.map((item) => item.slice(0, 500)).join("\n---\n")}`,
    );
}

function assertRejected(status: number): void {
    assert.ok(
        status === 401 || status === 403,
        `forged update was not rejected (status ${status})`,
    );
}

function addressCount(db: ReturnType<typeof createDb>, name = ADDRESS): number {
    const row = db.sqlite.prepare("SELECT COUNT(*) AS n FROM address WHERE name = ?").get(name) as { n: number };
    return row.n;
}

function mailCount(db: ReturnType<typeof createDb>): number {
    const row = db.sqlite.prepare("SELECT COUNT(*) AS n FROM raw_mails WHERE address = ?").get(ADDRESS) as { n: number };
    return row.n;
}

describe("telegram webhook authentication", { concurrency: false }, () => {
    it("rejects a forged /start update before the bot replies", async () => {
        const kv = createKv();
        const db = createDb();
        const env = baseEnv(kv, db, { TELEGRAM_WEBHOOK_SECRET: WEBHOOK_SECRET });
        await seedMailbox(env, kv, db);

        const response = await postWebhook(env, privateUpdate("/start", "/start", VICTIM_ID, ATTACKER_CHAT_ID));

        assert.equal(outbound.some((call) => call.telegramMethod === "sendMessage"), false);
        assertRejected(response.status);
    });

    it("rejects a forged /mails update that names the victim as sender and the attacker as chat", async () => {
        const kv = createKv();
        const db = createDb();
        const env = baseEnv(kv, db, { TELEGRAM_WEBHOOK_SECRET: WEBHOOK_SECRET });
        await seedMailbox(env, kv, db);
        const beforeKv = kv.snapshot();

        const response = await postWebhook(env, privateUpdate(`/mails ${ADDRESS}`, "/mails", VICTIM_ID, ATTACKER_CHAT_ID));

        assertRejected(response.status);
        assertNoDisclosure(response.text);
        assert.equal(addressCount(db), 1);
        assert.equal(mailCount(db), 1);
        assert.equal(kv.snapshot(), beforeKv);
    });

    it("rejects a forged /mails update that omits the address and would read the first mailbox", async () => {
        const kv = createKv();
        const db = createDb();
        const env = baseEnv(kv, db, { TELEGRAM_WEBHOOK_SECRET: WEBHOOK_SECRET });
        await seedMailbox(env, kv, db);

        const response = await postWebhook(env, privateUpdate("/mails", "/mails", VICTIM_ID, ATTACKER_CHAT_ID));

        assertRejected(response.status);
        assertNoDisclosure(response.text);
        assert.equal(mailCount(db), 1);
    });

    it("rejects a forged /mails update when the allow list contains the impersonated user", async () => {
        const kv = createKv();
        const db = createDb();
        const env = baseEnv(kv, db, { TELEGRAM_WEBHOOK_SECRET: WEBHOOK_SECRET });
        await seedMailbox(env, kv, db);
        await kv.put(CONSTANTS.TG_KV_SETTINGS_KEY, JSON.stringify({
            enableAllowList: true,
            allowList: [String(VICTIM_ID)],
            miniAppUrl: "",
            enableGlobalMailPush: false,
            globalMailPushList: [],
        }));

        const response = await postWebhook(env, privateUpdate(`/mails ${ADDRESS}`, "/mails", VICTIM_ID, ATTACKER_CHAT_ID));

        assertRejected(response.status);
        assertNoDisclosure(response.text);
    });

    it("rejects a forged update when the webhook secret binding is unset", async () => {
        const kv = createKv();
        const db = createDb();
        const env = baseEnv(kv, db);
        await seedMailbox(env, kv, db);

        const response = await postWebhook(env, privateUpdate(`/mails ${ADDRESS}`, "/mails", VICTIM_ID, ATTACKER_CHAT_ID));

        assertRejected(response.status);
        assertNoDisclosure(response.text);
        assert.equal(mailCount(db), 1);
    });

    it("rejects a forged update that presents a different secret header", async () => {
        const kv = createKv();
        const db = createDb();
        const env = baseEnv(kv, db, { TELEGRAM_WEBHOOK_SECRET: WEBHOOK_SECRET });
        await seedMailbox(env, kv, db);

        const response = await postWebhook(
            env,
            privateUpdate(`/mails ${ADDRESS}`, "/mails", VICTIM_ID, ATTACKER_CHAT_ID),
            { [SECRET_HEADER]: "test-webhook-secret-wrong" },
        );

        assertRejected(response.status);
        assertNoDisclosure(response.text);
    });

    it("does not treat a secret placed in the update body as the webhook secret header", async () => {
        const kv = createKv();
        const db = createDb();
        const env = baseEnv(kv, db, { TELEGRAM_WEBHOOK_SECRET: WEBHOOK_SECRET });
        await seedMailbox(env, kv, db);
        const update = {
            ...privateUpdate(`/mails ${ADDRESS}`, "/mails", VICTIM_ID, ATTACKER_CHAT_ID),
            secret_token: WEBHOOK_SECRET,
            TELEGRAM_WEBHOOK_SECRET: WEBHOOK_SECRET,
        };

        const response = await postWebhook(env, update);

        assertRejected(response.status);
        assertNoDisclosure(response.text);
    });

    it("does not deliver mailbox contents to a chat id that is not the sender, even with the webhook secret", async () => {
        const kv = createKv();
        const db = createDb();
        const env = baseEnv(kv, db, { TELEGRAM_WEBHOOK_SECRET: WEBHOOK_SECRET });
        await seedMailbox(env, kv, db);
        const beforeKv = kv.snapshot();

        const response = await postWebhook(
            env,
            privateUpdate(`/mails ${ADDRESS}`, "/mails", VICTIM_ID, ATTACKER_CHAT_ID),
            { [SECRET_HEADER]: WEBHOOK_SECRET },
        );

        assertNoDisclosure(response.text);
        assert.equal(addressCount(db), 1);
        assert.equal(mailCount(db), 1);
        assert.equal(kv.snapshot(), beforeKv);
        const sentToAttacker = outbound.filter((call) => {
            return call.body.includes(String(ATTACKER_CHAT_ID));
        });
        assert.equal(sentToAttacker.length, 0, "bot sent a message to the unbound chat");
    });

    it("delivers the sender's own mailbox when the secret matches and the private chat id is the sender id", async () => {
        const kv = createKv();
        const db = createDb();
        const env = baseEnv(kv, db, { TELEGRAM_WEBHOOK_SECRET: WEBHOOK_SECRET });
        await seedMailbox(env, kv, db);

        const response = await postWebhook(
            env,
            privateUpdate(`/mails ${ADDRESS}`, "/mails", VICTIM_ID, VICTIM_ID),
            { [SECRET_HEADER]: WEBHOOK_SECRET },
        );

        assert.equal(response.status, 200);
        const delivery = outbound.find((call) => {
            return call.telegramMethod === "sendMessage" && call.body.includes(MAIL_MARKER);
        });
        assert.ok(delivery, "expected the mailbox text to be sent to the sender");
        const payload = JSON.parse(delivery.body) as { chat_id: number; text: string };
        assert.equal(payload.chat_id, VICTIM_ID);
        assert.equal(payload.text.includes(MAIL_MARKER), true);
        assert.equal(response.text.includes(MAIL_MARKER), false);
    });

    it("rejects a forged /delete update and leaves the address in place when user deletion is enabled", async () => {
        const kv = createKv();
        const db = createDb();
        const env = baseEnv(kv, db, {
            TELEGRAM_WEBHOOK_SECRET: WEBHOOK_SECRET,
            ENABLE_USER_DELETE_EMAIL: "true",
        });
        await seedMailbox(env, kv, db);
        const beforeKv = kv.snapshot();

        const response = await postWebhook(
            env,
            privateUpdate(`/delete ${ADDRESS}`, "/delete", VICTIM_ID, ATTACKER_CHAT_ID),
        );

        assertRejected(response.status);
        assert.equal(addressCount(db), 1);
        assert.equal(mailCount(db), 1);
        assert.equal(kv.snapshot(), beforeKv);
        assertNoDisclosure(response.text);
    });

    it("does not delete a mailbox for a mismatched chat even with the webhook secret", async () => {
        const kv = createKv();
        const db = createDb();
        const env = baseEnv(kv, db, {
            TELEGRAM_WEBHOOK_SECRET: WEBHOOK_SECRET,
            ENABLE_USER_DELETE_EMAIL: "true",
        });
        await seedMailbox(env, kv, db);
        const beforeKv = kv.snapshot();

        await postWebhook(
            env,
            privateUpdate(`/delete ${ADDRESS}`, "/delete", VICTIM_ID, ATTACKER_CHAT_ID),
            { [SECRET_HEADER]: WEBHOOK_SECRET },
        );

        assert.equal(addressCount(db), 1);
        assert.equal(mailCount(db), 1);
        assert.equal(kv.snapshot(), beforeKv);
    });

    it("rejects a forged /address update that would list the victim's addresses", async () => {
        const kv = createKv();
        const db = createDb();
        const env = baseEnv(kv, db, { TELEGRAM_WEBHOOK_SECRET: WEBHOOK_SECRET });
        await seedMailbox(env, kv, db);

        const response = await postWebhook(env, privateUpdate("/address", "/address", VICTIM_ID, ATTACKER_CHAT_ID));

        assertRejected(response.status);
        assertNoDisclosure(response.text);
    });

    it("rejects a forged /new update and does not create an address", async () => {
        const kv = createKv();
        const db = createDb();
        const env = baseEnv(kv, db, { TELEGRAM_WEBHOOK_SECRET: WEBHOOK_SECRET });
        await seedMailbox(env, kv, db);
        const beforeKv = kv.snapshot();
        const beforeCount = db.sqlite.prepare("SELECT COUNT(*) AS n FROM address").get() as { n: number };

        const response = await postWebhook(
            env,
            privateUpdate("/new victimnew@example.test", "/new", VICTIM_ID, ATTACKER_CHAT_ID),
        );

        const afterCount = db.sqlite.prepare("SELECT COUNT(*) AS n FROM address").get() as { n: number };
        assert.equal(afterCount.n, beforeCount.n);
        assert.equal(kv.snapshot(), beforeKv);
        assertNoDisclosure(response.text);
        assertRejected(response.status);
    });

    it("rejects a forged /bind update and does not attach another mailbox to the victim", async () => {
        const kv = createKv();
        const db = createDb();
        const env = baseEnv(kv, db, { TELEGRAM_WEBHOOK_SECRET: WEBHOOK_SECRET });
        await seedMailbox(env, kv, db);
        db.sqlite.prepare("INSERT INTO address(name) VALUES (?)").run(OTHER_ADDRESS);
        const otherId = db.sqlite.prepare("SELECT id FROM address WHERE name = ?").get(OTHER_ADDRESS) as { id: number };
        const otherJwt = await Jwt.sign({ address: OTHER_ADDRESS, address_id: otherId.id }, JWT_SECRET, "HS256");
        const beforeKv = kv.snapshot();

        const response = await postWebhook(
            env,
            privateUpdate(`/bind ${otherJwt}`, "/bind", VICTIM_ID, ATTACKER_CHAT_ID),
        );

        assertRejected(response.status);
        assert.equal(kv.snapshot(), beforeKv);
        assert.equal(kv.store.has(`${CONSTANTS.TG_KV_PREFIX}:${OTHER_ADDRESS}`), false);
    });

    it("rejects a forged /unbind update and keeps the victim binding", async () => {
        const kv = createKv();
        const db = createDb();
        const env = baseEnv(kv, db, { TELEGRAM_WEBHOOK_SECRET: WEBHOOK_SECRET });
        await seedMailbox(env, kv, db);
        const beforeKv = kv.snapshot();

        const response = await postWebhook(
            env,
            privateUpdate(`/unbind ${ADDRESS}`, "/unbind", VICTIM_ID, ATTACKER_CHAT_ID),
        );

        assertRejected(response.status);
        assert.equal(kv.snapshot(), beforeKv);
        assert.equal(await kv.get(`${CONSTANTS.TG_KV_PREFIX}:${ADDRESS}`), String(VICTIM_ID));
    });

    it("rejects a forged /cleaninvalidaddress update and keeps invalid bindings", async () => {
        const kv = createKv();
        const db = createDb();
        const env = baseEnv(kv, db, { TELEGRAM_WEBHOOK_SECRET: WEBHOOK_SECRET });
        const { jwt } = await seedMailbox(env, kv, db);
        await kv.put(`${CONSTANTS.TG_KV_PREFIX}:${VICTIM_ID}`, JSON.stringify([jwt, "not-a-jwt"]));
        const beforeKv = kv.snapshot();

        const response = await postWebhook(
            env,
            privateUpdate("/cleaninvalidaddress", "/cleaninvalidaddress", VICTIM_ID, ATTACKER_CHAT_ID),
        );

        assertRejected(response.status);
        assert.equal(kv.snapshot(), beforeKv);
        assertNoDisclosure(response.text);
    });

    it("rejects a forged mail callback and does not send the victim mailbox", async () => {
        const kv = createKv();
        const db = createDb();
        const env = baseEnv(kv, db, { TELEGRAM_WEBHOOK_SECRET: WEBHOOK_SECRET });
        await seedMailbox(env, kv, db);

        const response = await postWebhook(
            env,
            callbackUpdate(`mail_${ADDRESS}_0`, ATTACKER_CHAT_ID, VICTIM_ID),
        );

        assertNoDisclosure(response.text);
        assertRejected(response.status);
    });

    it("does not let a callback use the victim sender id while replying to the attacker chat", async () => {
        const kv = createKv();
        const db = createDb();
        const env = baseEnv(kv, db, { TELEGRAM_WEBHOOK_SECRET: WEBHOOK_SECRET });
        await seedMailbox(env, kv, db);

        const response = await postWebhook(
            env,
            callbackUpdate(`mail_${ADDRESS}_0`, VICTIM_ID, ATTACKER_CHAT_ID),
            { [SECRET_HEADER]: WEBHOOK_SECRET },
        );

        // Callback identity is the message chat id, so this split must not
        // return the stored mailbox. The address string itself is copied from
        // the update the caller supplied.
        const blobs = [response.text, ...outbound.map((call) => call.body)];
        assert.equal(blobs.some((item) => item.includes(MAIL_MARKER)), false);
    });

    it("registers the webhook with the configured secret", async () => {
        const kv = createKv();
        const db = createDb();
        const env = baseEnv(kv, db, { TELEGRAM_WEBHOOK_SECRET: WEBHOOK_SECRET });
        outbound.length = 0;
        const response = await app.fetch(new Request("https://mail.example.test/admin/telegram/init", {
            method: "POST",
            headers: { "x-admin-auth": ADMIN_PASSWORD },
        }), env);
        assert.equal(response.status, 200);
        const setWebhook = outbound.find((call) => call.telegramMethod === "setWebhook");
        assert.ok(setWebhook, "setWebhook was not called");
        const payload = JSON.parse(setWebhook.body) as { url?: string; secret_token?: string };
        assert.equal(payload.url, "https://mail.example.test/telegram/webhook");
        assert.equal(payload.secret_token, WEBHOOK_SECRET);
    });

    it("does not register a webhook when the secret binding is unset", async () => {
        const openKv = createKv();
        const openDb = createDb();
        const openEnv = baseEnv(openKv, openDb);
        outbound.length = 0;
        const openResponse = await app.fetch(new Request("https://mail.example.test/admin/telegram/init", {
            method: "POST",
            headers: { "x-admin-auth": ADMIN_PASSWORD },
        }), openEnv);
        assert.equal(
            outbound.some((call) => call.telegramMethod === "setWebhook"),
            false,
            "webhook was registered without a secret",
        );
        assert.ok(openResponse.status === 401 || openResponse.status === 403);
    });
});
