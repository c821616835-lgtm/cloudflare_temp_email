/**
 * Telegram unbind must not drop another user's mail delivery or saved mailbox
 * credentials. The caller's own mailbox can still be unbound.
 *
 * Covered entry points:
 * - POST /telegram/webhook  (/unbind command)
 * - POST /telegram/unbind_address  (mini app)
 *
 * Not covered: unbindTelegramByAddress. Address deletion and user-to-user
 * transfer call it only after a separate ownership check, and the user id is
 * loaded from the address mapping rather than taken from the caller.
 */
import { Writable, Readable } from "node:stream";
import https from "node:https";
import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { Jwt } from "hono/utils/jwt";
import worker from "../src/worker";
import { bindTelegramAddress } from "../src/telegram_api/common";
import { sendMailToTelegram } from "../src/telegram_api";

const JWT_SECRET = "placeholder-jwt-secret";
const BOT_TOKEN = "placeholder-telegram-bot-token";
const ATTACKER_ID = "1001";
const VICTIM_ID = "2002";
const ATTACKER_ADDRESS = "attacker-mailbox@example.com";
const VICTIM_ADDRESS = "victim-mailbox@example.com";

type TgCall = { method: string; chatId?: string };

const telegramCalls: TgCall[] = [];
const originalRequest = https.request;

class MemoryKv {
    private store = new Map<string, string>();
    private removed: string[] = [];
    private replaced: { previous: string; next: string }[] = [];

    async get(key: string, type?: string): Promise<unknown> {
        const value = this.store.get(key);
        if (value === undefined) {
            return null;
        }
        if (type === "json") {
            return JSON.parse(value);
        }
        return value;
    }

    async put(key: string, value: string): Promise<void> {
        const previous = this.store.get(key);
        if (previous !== undefined && previous !== value) {
            this.replaced.push({ previous, next: value });
        }
        this.store.set(key, value);
    }

    async delete(key: string): Promise<void> {
        const previous = this.store.get(key);
        if (previous !== undefined) {
            this.removed.push(previous);
        }
        this.store.delete(key);
    }

    takeRemoved(): string[] {
        const removed = this.removed;
        this.removed = [];
        return removed;
    }

    takeReplaced(): { previous: string; next: string }[] {
        const replaced = this.replaced;
        this.replaced = [];
        return replaced;
    }
}

class MemoryDb {
    prepare(sql: string) {
        return {
            bind(..._args: unknown[]) {
                return {
                    async first() {
                        if (sql.includes("FROM raw_mails")) {
                            return null;
                        }
                        return null;
                    },
                    async run() {
                        return { success: true };
                    },
                    async all() {
                        return { results: [] };
                    },
                };
            },
        };
    }
}

function installTelegramHttpStub(): void {
    https.request = function (this: unknown, options: unknown, callback?: unknown) {
        const opts = options as { hostname?: string; host?: string; path?: string };
        const host = opts?.hostname || opts?.host || "";
        if (host !== "api.telegram.org") {
            return originalRequest.apply(this, arguments as unknown as Parameters<typeof https.request>);
        }
        const method = String(opts.path || "").split("/").filter(Boolean).pop() || "";
        const chunks: Buffer[] = [];
        const req = new Writable({
            write(chunk, _encoding, done) {
                chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
                done();
            },
        });
        const client = req as Writable & {
            abort: () => void;
            destroy: () => void;
            setTimeout: () => Writable;
            setHeader: () => void;
            getHeader: () => undefined;
            removeHeader: () => void;
            flushHeaders: () => void;
        };
        client.abort = () => undefined;
        client.destroy = () => undefined;
        client.setTimeout = () => req;
        client.setHeader = () => undefined;
        client.getHeader = () => undefined;
        client.removeHeader = () => undefined;
        client.flushHeaders = () => undefined;
        req.on("finish", () => {
            let body: { chat_id?: string | number } = {};
            if (chunks.length > 0) {
                try {
                    body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
                } catch {
                    body = {};
                }
            }
            const chatId = body.chat_id === undefined ? undefined : String(body.chat_id);
            telegramCalls.push({ method, chatId });
            const result = method === "getMe"
                ? { id: 9001, is_bot: true, first_name: "Test Bot", username: "placeholder_bot" }
                : { message_id: 1, date: 1, chat: { id: body.chat_id, type: "private" } };
            const payload = Buffer.from(JSON.stringify({ ok: true, result }));
            const res = Readable.from([payload]) as Readable & {
                statusCode: number;
                statusMessage: string;
                headers: Record<string, string>;
            };
            res.statusCode = 200;
            res.statusMessage = "OK";
            res.headers = { "content-type": "application/json" };
            req.emit("response", res);
            if (typeof callback === "function") {
                (callback as (response: Readable) => void)(res);
            }
        });
        return req as unknown as ReturnType<typeof https.request>;
    } as typeof https.request;
}

before(() => {
    installTelegramHttpStub();
});

after(() => {
    https.request = originalRequest;
});

function makeEnv(kv: MemoryKv) {
    return {
        DB: new MemoryDb(),
        KV: kv,
        JWT_SECRET,
        TELEGRAM_BOT_TOKEN: BOT_TOKEN,
    };
}

async function signInitData(userId: string): Promise<string> {
    const params = new URLSearchParams();
    params.set("auth_date", String(Math.floor(Date.now() / 1000)));
    params.set("user", JSON.stringify({ id: Number(userId), first_name: "User" }));
    params.sort();
    const dataToCheck = [...params.entries()].map(([key, value]) => `${key}=${value}`).join("\n");
    const encoder = new TextEncoder();
    const cryptoKey = await crypto.subtle.importKey(
        "raw",
        encoder.encode("WebAppData"),
        { name: "HMAC", hash: "SHA-256" },
        false,
        ["sign"],
    );
    const secretKeyBuffer = await crypto.subtle.sign("HMAC", cryptoKey, encoder.encode(BOT_TOKEN));
    const secretKey = await crypto.subtle.importKey(
        "raw",
        secretKeyBuffer,
        { name: "HMAC", hash: "SHA-256" },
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

async function bindMailbox(env: ReturnType<typeof makeEnv>, userId: string, address: string, addressId: number): Promise<string> {
    const jwt = await Jwt.sign({ address, address_id: addressId }, JWT_SECRET, "HS256");
    const bound = await bindTelegramAddress({ env } as unknown as ContextEnv, userId, jwt);
    assert.equal(bound, address);
    return jwt;
}

type ContextEnv = { env: ReturnType<typeof makeEnv> };

async function callWorker(env: ReturnType<typeof makeEnv>, path: string, body: unknown): Promise<Response> {
    const response = await worker.fetch(new Request(`https://example.com${path}`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
    }), env, {});
    process.exitCode = undefined;
    return response;
}

function unbindUpdate(fromId: string, address: string) {
    const command = "/unbind";
    return {
        update_id: Math.floor(Math.random() * 1_000_000_000),
        message: {
            message_id: 1,
            date: Math.floor(Date.now() / 1000),
            text: `${command} ${address}`,
            entities: [{ type: "bot_command", offset: 0, length: command.length }],
            from: { id: Number(fromId), is_bot: false, first_name: "User" },
            chat: { id: Number(fromId), type: "private", first_name: "User" },
        },
    };
}

async function savedAddresses(env: ReturnType<typeof makeEnv>, userId: string): Promise<string[]> {
    const response = await callWorker(env, "/telegram/get_bind_address", {
        initData: await signInitData(userId),
    });
    const text = await response.text();
    assert.equal(response.status, 200, text);
    const rows = JSON.parse(text) as { address: string }[];
    return rows.map((row) => row.address);
}

async function deliveryTargets(env: ReturnType<typeof makeEnv>, address: string): Promise<string[]> {
    const start = telegramCalls.length;
    await sendMailToTelegram(
        { env } as unknown as ContextEnv,
        address,
        {
            rawEmail: "From: sender@example.com\r\nSubject: hi\r\n\r\nhello\r\n",
            parsedEmail: {
                sender: "sender@example.com",
                subject: "hi",
                text: "hello",
                html: "",
            },
        },
        "message-1",
    );
    return telegramCalls.slice(start)
        .filter((call) => call.method === "sendMessage" && call.chatId)
        .map((call) => call.chatId as string);
}

function assertVictimRecordsKept(kv: MemoryKv, victimJwt: string): void {
    const removed = kv.takeRemoved();
    const replaced = kv.takeReplaced();
    const droppedDelivery = removed.includes(VICTIM_ID)
        || replaced.some((change) => change.previous === VICTIM_ID && change.next !== VICTIM_ID);
    const droppedCredential = removed.some((value) => value.includes(victimJwt))
        || replaced.some((change) => change.previous.includes(victimJwt) && !change.next.includes(victimJwt));
    assert.equal(droppedDelivery, false, "victim telegram delivery mapping was removed");
    assert.equal(droppedCredential, false, "victim saved mailbox credential was removed");
}

async function setupPair(): Promise<{ env: ReturnType<typeof makeEnv>; kv: MemoryKv; victimJwt: string }> {
    const kv = new MemoryKv();
    const env = makeEnv(kv);
    await bindMailbox(env, ATTACKER_ID, ATTACKER_ADDRESS, 1);
    const victimJwt = await bindMailbox(env, VICTIM_ID, VICTIM_ADDRESS, 2);
    kv.takeRemoved();
    kv.takeReplaced();
    telegramCalls.length = 0;
    return { env, kv, victimJwt };
}

async function assertCallerCanUnbindOwnMailbox(env: ReturnType<typeof makeEnv>, unbindOwn: () => Promise<void>): Promise<void> {
    await unbindOwn();
    assert.equal((await deliveryTargets(env, ATTACKER_ADDRESS)).includes(ATTACKER_ID), false);
    assert.equal((await savedAddresses(env, ATTACKER_ID)).includes(ATTACKER_ADDRESS), false);
    assert.equal((await deliveryTargets(env, VICTIM_ADDRESS)).includes(VICTIM_ID), true);
    assert.equal((await savedAddresses(env, VICTIM_ID)).includes(VICTIM_ADDRESS), true);
}

test("webhook unbind of the caller's own mailbox stops only that delivery", async () => {
    const { env } = await setupPair();
    await assertCallerCanUnbindOwnMailbox(env, () =>
        callWorker(env, "/telegram/webhook", unbindUpdate(ATTACKER_ID, ATTACKER_ADDRESS)).then(() => undefined));
});

test("webhook unbind of another mailbox leaves that mailbox's delivery and saved credential", async () => {
    const { env, kv, victimJwt } = await setupPair();
    await callWorker(env, "/telegram/webhook", unbindUpdate(ATTACKER_ID, VICTIM_ADDRESS));
    assertVictimRecordsKept(kv, victimJwt);
    assert.equal((await deliveryTargets(env, VICTIM_ADDRESS)).includes(VICTIM_ID), true);
    assert.equal((await savedAddresses(env, VICTIM_ID)).includes(VICTIM_ADDRESS), true);
    assert.equal((await deliveryTargets(env, ATTACKER_ADDRESS)).includes(ATTACKER_ID), true);
    await assertCallerCanUnbindOwnMailbox(env, () =>
        callWorker(env, "/telegram/webhook", unbindUpdate(ATTACKER_ID, ATTACKER_ADDRESS)).then(() => undefined));
});

test("webhook unbind addressed by another user's id keeps that user's saved mailboxes", async () => {
    const { env, kv, victimJwt } = await setupPair();
    await callWorker(env, "/telegram/webhook", unbindUpdate(ATTACKER_ID, VICTIM_ID));
    assertVictimRecordsKept(kv, victimJwt);
    assert.equal((await savedAddresses(env, VICTIM_ID)).includes(VICTIM_ADDRESS), true);
    assert.equal((await deliveryTargets(env, VICTIM_ADDRESS)).includes(VICTIM_ID), true);
    assert.equal((await savedAddresses(env, ATTACKER_ID)).includes(ATTACKER_ADDRESS), true);
    await assertCallerCanUnbindOwnMailbox(env, () =>
        callWorker(env, "/telegram/webhook", unbindUpdate(ATTACKER_ID, ATTACKER_ADDRESS)).then(() => undefined));
});

test("mini app unbind of the caller's own mailbox stops only that delivery", async () => {
    const { env } = await setupPair();
    await assertCallerCanUnbindOwnMailbox(env, async () => {
        await callWorker(env, "/telegram/unbind_address", {
            initData: await signInitData(ATTACKER_ID),
            address: ATTACKER_ADDRESS,
        });
    });
});

test("mini app unbind of another mailbox leaves that mailbox's delivery and saved credential", async () => {
    const { env, kv, victimJwt } = await setupPair();
    await callWorker(env, "/telegram/unbind_address", {
        initData: await signInitData(ATTACKER_ID),
        address: VICTIM_ADDRESS,
    });
    assertVictimRecordsKept(kv, victimJwt);
    assert.equal((await deliveryTargets(env, VICTIM_ADDRESS)).includes(VICTIM_ID), true);
    assert.equal((await savedAddresses(env, VICTIM_ID)).includes(VICTIM_ADDRESS), true);
    assert.equal((await deliveryTargets(env, ATTACKER_ADDRESS)).includes(ATTACKER_ID), true);
    await assertCallerCanUnbindOwnMailbox(env, async () => {
        await callWorker(env, "/telegram/unbind_address", {
            initData: await signInitData(ATTACKER_ID),
            address: ATTACKER_ADDRESS,
        });
    });
});

test("mini app unbind addressed by another user's id keeps that user's saved mailboxes", async () => {
    const { env, kv, victimJwt } = await setupPair();
    await callWorker(env, "/telegram/unbind_address", {
        initData: await signInitData(ATTACKER_ID),
        address: VICTIM_ID,
    });
    assertVictimRecordsKept(kv, victimJwt);
    assert.equal((await savedAddresses(env, VICTIM_ID)).includes(VICTIM_ADDRESS), true);
    assert.equal((await deliveryTargets(env, VICTIM_ADDRESS)).includes(VICTIM_ID), true);
    assert.equal((await savedAddresses(env, ATTACKER_ID)).includes(ATTACKER_ADDRESS), true);
    await assertCallerCanUnbindOwnMailbox(env, async () => {
        await callWorker(env, "/telegram/unbind_address", {
            initData: await signInitData(ATTACKER_ID),
            address: ATTACKER_ADDRESS,
        });
    });
});
