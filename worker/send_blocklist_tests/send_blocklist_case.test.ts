/**
 * Outbound send block-list tests.
 *
 * The admin send block list is a list of keywords. A recipient must be
 * rejected, and no mail transport may be called, when the recipient
 * contains a keyword using case-insensitive comparison. These tests fail
 * while the comparison stays case-sensitive.
 */
import assert from "node:assert/strict";
import test from "node:test";
import { Jwt } from "hono/utils/jwt";

import app from "../src/worker.ts";
import { CONSTANTS } from "../src/constants.ts";

const JWT_SECRET = "test-jwt-secret";
const SENDER = "sender@temp.test";
const VERIFY_SENDER = "verify@temp.test";
const RESEND_URL = "https://api.resend.com/emails";

type Delivery = {
    transport: "resend" | "smtp" | "cloudflare-email";
    recipient: string;
};

type DbState = {
    settings: Record<string, string>;
    balance: number;
    writes: { sql: string; args: unknown[] }[];
};

const resendBodies: { to?: unknown }[] = [];

function installFetchStub(): void {
    const original = globalThis.fetch;
    globalThis.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = typeof input === "string"
            ? input
            : input instanceof URL
                ? input.href
                : input.url;
        if (url === RESEND_URL) {
            const body = JSON.parse(String(init?.body ?? "{}"));
            resendBodies.push(body);
            return new Response(JSON.stringify({ id: "email_test" }), {
                status: 200,
                headers: { "content-type": "application/json" },
            });
        }
        return original(input, init);
    };
}

installFetchStub();

function resetTransports(): void {
    resendBodies.length = 0;
    globalThis.__smtpSessions = [];
    globalThis.__cfEmailMessages = [];
}

function deliveries(): Delivery[] {
    const found: Delivery[] = [];
    for (const body of resendBodies) {
        found.push({ transport: "resend", recipient: recipientFromResendTo(body.to) });
    }
    for (const session of globalThis.__smtpSessions ?? []) {
        for (const rcpt of session.rcpt) {
            found.push({ transport: "smtp", recipient: rcpt });
        }
    }
    for (const message of globalThis.__cfEmailMessages ?? []) {
        found.push({ transport: "cloudflare-email", recipient: String(message.to) });
    }
    return found;
}

function recipientFromResendTo(to: unknown): string {
    if (typeof to !== "string") {
        return JSON.stringify(to);
    }
    const wrapped = to.match(/<([^>]+)>\s*$/);
    return wrapped ? wrapped[1] : to;
}

function createDb(settings: Record<string, unknown>, balance = 5): DbState & {
    prepare: (sql: string) => {
        bind: (...args: unknown[]) => ReturnType<DbState & { prepare: (sql: string) => unknown }>["prepare"] extends never ? never : {
            first: (column?: string) => Promise<unknown>;
            run: () => Promise<{ success: boolean }>;
            all: () => Promise<{ results: [] }>;
        };
    };
} {
    const state: DbState = {
        settings: Object.fromEntries(
            Object.entries(settings).map(([key, value]) => [key, JSON.stringify(value)])
        ),
        balance,
        writes: [],
    };
    const db = {
        ...state,
        prepare(sql: string) {
            let args: unknown[] = [];
            const statement = {
                bind(...bound: unknown[]) {
                    args = bound;
                    return statement;
                },
                async first(column?: string) {
                    if (sql.includes("FROM settings")) {
                        const value = state.settings[String(args[0])];
                        if (value == null) {
                            return null;
                        }
                        return column ? value : { value };
                    }
                    if (sql.includes("FROM address_sender")) {
                        if (state.balance <= 0) {
                            return null;
                        }
                        return column ? state.balance : { balance: state.balance };
                    }
                    return null;
                },
                async run() {
                    state.writes.push({ sql, args: [...args] });
                    if (sql.includes("UPDATE address_sender")) {
                        state.balance -= 1;
                    }
                    return { success: true };
                },
                async all() {
                    return { results: [] as [] };
                },
            };
            return statement;
        },
    };
    return db;
}

function baseEnv(db: ReturnType<typeof createDb>, extra: Record<string, unknown> = {}) {
    return {
        DB: db,
        KV: {
            async get() {
                return null;
            },
            async put() {
                throw new Error("KV put was not expected");
            },
        },
        JWT_SECRET,
        DOMAINS: ["temp.test"],
        DEFAULT_LANG: "en",
        ...extra,
    };
}

async function signAddress(address: string): Promise<string> {
    return await Jwt.sign({ address }, JWT_SECRET, "HS256");
}

function sendboxWrites(db: ReturnType<typeof createDb>) {
    return db.writes.filter((write) => write.sql.includes("INSERT INTO sendbox"));
}

function balanceWrites(db: ReturnType<typeof createDb>) {
    return db.writes.filter((write) => write.sql.includes("UPDATE address_sender"));
}

async function sendAsMailbox(
    db: ReturnType<typeof createDb>,
    env: Record<string, unknown>,
    toMail: string,
    path: "/api/send_mail" | "/external/api/send_mail" = "/api/send_mail",
) {
    const token = await signAddress(SENDER);
    const payload = {
        to_mail: toMail,
        subject: "hello",
        content: "body",
        is_html: false,
    };
    const headers: Record<string, string> = { "content-type": "application/json" };
    let body: unknown = payload;
    if (path === "/external/api/send_mail") {
        body = { token, ...payload };
    } else {
        headers.authorization = `Bearer ${token}`;
    }
    return await app.fetch(new Request(`http://worker.test${path}`, {
        method: "POST",
        headers,
        body: JSON.stringify(body),
    }), baseEnv(db, env));
}

function blockSettings(sendBlockList: string[], extra: Record<string, unknown> = {}) {
    return {
        [CONSTANTS.SEND_BLOCK_LIST_KEY]: sendBlockList,
        [CONSTANTS.NO_LIMIT_SEND_ADDRESS_LIST_KEY]: [],
        [CONSTANTS.VERIFIED_ADDRESS_LIST_KEY]: [],
        ...extra,
    };
}

const resendEnv = { RESEND_TOKEN: "placeholder-resend-token" };

const smtpEnv = {
    SMTP_CONFIG: {
        "temp.test": {
            host: "smtp.test",
            port: 25,
            secure: false,
            startTls: false,
            socketTimeoutMs: 1000,
        },
    },
};

function assertBlocked(status: number, text: string, db: ReturnType<typeof createDb>) {
    const sent = deliveries();
    assert.deepEqual(sent, [], `mail was handed to a transport: ${JSON.stringify(sent)}`);
    assert.ok(status === 400 || status === 500, `expected rejection, got ${status}: ${text}`);
    assert.match(text, /blocked/i);
    assert.deepEqual(sendboxWrites(db), []);
    assert.deepEqual(balanceWrites(db), []);
}

test.beforeEach(() => {
    resetTransports();
});

test("resend rejects the blocked recipient and does not call Resend", async () => {
    const db = createDb(blockSettings(["ceo@company.example"]));
    const response = await sendAsMailbox(db, resendEnv, "ceo@company.example");
    assertBlocked(response.status, await response.text(), db);
});

test("resend rejects a recipient that differs only by domain case", async () => {
    const db = createDb(blockSettings(["ceo@company.example"]));
    const response = await sendAsMailbox(db, resendEnv, "ceo@Company.Example");
    assertBlocked(response.status, await response.text(), db);
});

test("resend rejects a recipient that differs only by local-part case", async () => {
    const db = createDb(blockSettings(["ceo@company.example"]));
    const response = await sendAsMailbox(db, resendEnv, "CEO@company.example");
    assertBlocked(response.status, await response.text(), db);
});

test("resend rejects a recipient when both the local part and the domain differ in case", async () => {
    const db = createDb(blockSettings(["ceo@company.example"]));
    const response = await sendAsMailbox(db, resendEnv, "CEO@Company.Example");
    assertBlocked(response.status, await response.text(), db);
});

test("resend rejects a lowercase recipient when the block keyword is stored in mixed case", async () => {
    const db = createDb(blockSettings(["CEO@Company.Example"]));
    const response = await sendAsMailbox(db, resendEnv, "ceo@company.example");
    assertBlocked(response.status, await response.text(), db);
});

test("resend rejects a domain-keyword hit when only the domain case differs", async () => {
    const db = createDb(blockSettings(["company.example"]));
    const response = await sendAsMailbox(db, resendEnv, "person@Company.Example");
    assertBlocked(response.status, await response.text(), db);
});

test("resend rejects a keyword hit inside the local part when the case differs", async () => {
    const db = createDb(blockSettings(["blocked"]));
    const response = await sendAsMailbox(db, resendEnv, "Blocked.person@company.example");
    assertBlocked(response.status, await response.text(), db);
});

test("resend still delivers a recipient that does not contain a block keyword", async () => {
    const db = createDb(blockSettings(["ceo@company.example"]));
    const toMail = "person@other.test";
    const response = await sendAsMailbox(db, resendEnv, toMail);
    assert.equal(response.status, 200);
    assert.deepEqual(deliveries(), [{ transport: "resend", recipient: toMail }]);
    assert.equal(sendboxWrites(db).length, 1);
    assert.equal(balanceWrites(db).length, 1);
    const saved = JSON.parse(String(sendboxWrites(db)[0].args[1]));
    assert.equal(saved.to_mail, toMail);
});

test("smtp rejects a case-variant recipient before RCPT TO", async () => {
    const db = createDb(blockSettings(["ceo@company.example"]));
    const response = await sendAsMailbox(db, smtpEnv, "CEO@Company.Example");
    assertBlocked(response.status, await response.text(), db);
});

test("smtp delivers an unblocked recipient as the exact RCPT TO address", async () => {
    const db = createDb(blockSettings(["ceo@company.example"]));
    const toMail = "person@other.test";
    const response = await sendAsMailbox(db, smtpEnv, toMail);
    assert.equal(response.status, 200);
    assert.deepEqual(deliveries(), [{ transport: "smtp", recipient: toMail }]);
});

test("smtp rejects a domain keyword when the recipient domain case differs", async () => {
    const db = createDb(blockSettings(["Company.Example"]));
    const response = await sendAsMailbox(db, smtpEnv, "person@company.example");
    assertBlocked(response.status, await response.text(), db);
});

test("cloudflare email rejects a verified recipient whose case differs from the block keyword", async () => {
    const toMail = "CEO@Company.Example";
    const db = createDb(blockSettings(["ceo@company.example"], {
        [CONSTANTS.VERIFIED_ADDRESS_LIST_KEY]: [toMail],
    }));
    const response = await sendAsMailbox(db, {
        SEND_MAIL: {
            async send(message: { to: string }) {
                const sent = globalThis.__cfSentMessages ?? [];
                sent.push(message);
                globalThis.__cfSentMessages = sent;
            },
        },
    }, toMail);
    assertBlocked(response.status, await response.text(), db);
    assert.deepEqual(globalThis.__cfSentMessages ?? [], []);
});

test("external send API rejects a case-variant recipient before Resend is called", async () => {
    const db = createDb(blockSettings(["ceo@company.example"]));
    const response = await sendAsMailbox(db, resendEnv, "ceo@Company.Example", "/external/api/send_mail");
    assertBlocked(response.status, await response.text(), db);
});

test("verify-code send rejects a case-variant recipient and does not store a code", async () => {
    const kvStore = new Map<string, string>();
    const db = createDb({
        ...blockSettings(["ceo@company.example"]),
        [CONSTANTS.USER_SETTINGS_KEY]: {
            enable: true,
            enableMailVerify: true,
            verifyMailSender: VERIFY_SENDER,
            enableMailAllowList: false,
        },
    });
    const env = {
        ...resendEnv,
        KV: {
            async get(key: string) {
                return kvStore.get(key) ?? null;
            },
            async put(key: string, value: string) {
                kvStore.set(key, value);
            },
        },
    };
    const toMail = "CEO@Company.Example";
    const response = await app.fetch(new Request("http://worker.test/user_api/verify_code", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ email: toMail }),
    }), baseEnv(db, env));
    const text = await response.text();
    assertBlocked(response.status, text, db);
    assert.equal(kvStore.size, 0);
});

test("admin send rejects a case-variant recipient before the transport", async () => {
    const db = createDb(blockSettings(["ceo@company.example"]));
    const response = await app.fetch(new Request("http://worker.test/admin/send_mail", {
        method: "POST",
        headers: {
            "content-type": "application/json",
            "x-admin-auth": "placeholder-admin-auth",
        },
        body: JSON.stringify({
            from_mail: SENDER,
            to_mail: "CEO@Company.Example",
            subject: "hello",
            content: "body",
            is_html: false,
        }),
    }), baseEnv(db, {
        ...resendEnv,
        ADMIN_PASSWORDS: ["placeholder-admin-auth"],
    }));
    assertBlocked(response.status, await response.text(), db);
});

test("a later unblocked send is not affected by an earlier blocked case-variant", async () => {
    const db = createDb(blockSettings(["ceo@company.example"]));
    const blocked = await sendAsMailbox(db, resendEnv, "CEO@Company.Example");
    assertBlocked(blocked.status, await blocked.text(), db);
    resetTransports();
    const toMail = "person@other.test";
    const allowed = await sendAsMailbox(db, resendEnv, toMail);
    assert.equal(allowed.status, 200);
    assert.deepEqual(deliveries(), [{ transport: "resend", recipient: toMail }]);
});

declare global {
    var __smtpSessions: { rcpt: string[]; writes: string[] }[] | undefined;
    var __cfEmailMessages: { from: string; to: string; raw: string }[] | undefined;
    var __cfSentMessages: { to: string }[] | undefined;
}
