/**
 * Domain forwarding must copy a message only when the recipient's domain
 * (the part after the last @) is exactly a configured domain, or is a
 * subdomain of it (the domain ends with "." plus the configured domain).
 *
 * A configured domain of example.com may forward alice@example.com and
 * alice@vip.example.com. It must not forward a different domain whose
 * text merely ends with that string, such as notexample.com,
 * myexample.com, or vipclients.com, and it must not treat the local part
 * as the domain.
 *
 * Both ways a forward rule reaches the inbound handler are covered:
 * the admin account-settings list, and SUBDOMAIN_FORWARD_ADDRESS_LIST.
 * These tests fail while matching uses a raw endsWith on the full address.
 */
import assert from "node:assert/strict";
import test from "node:test";

import worker from "../src/worker.ts";

const ADMIN_AUTH_HEADER = "placeholder-admin-auth";
const JWT_SECRET = "placeholder-jwt-secret";

const OUTSIDE_EXAMPLE = "outside-example@mailbox.test";
const OUTSIDE_CLIENTS = "outside-clients@mailbox.test";
const OUTSIDE_OTHER = "outside-other@mailbox.test";
const OUTSIDE_SHORT = "outside-short@mailbox.test";
const OUTSIDE_CATCH_ALL = "outside-catch-all@mailbox.test";

type ForwardCall = {
    recipient: string;
    rcptTo: string;
    raw: string;
};

type StoredSettings = Map<string, string>;

function createDb(): { db: D1Database; settings: StoredSettings } {
    const settings: StoredSettings = new Map();
    const db = {
        prepare(sql: string) {
            const text = sql.replace(/\s+/g, " ").trim();
            return {
                bind(...args: unknown[]) {
                    return {
                        async first(col?: string) {
                            if (text.startsWith("SELECT value FROM settings where key = ?")) {
                                const value = settings.get(String(args[0]));
                                if (value == null) return null;
                                if (col === "value") return value;
                                return { value };
                            }
                            if (text.startsWith("SELECT id FROM address where name = ?")) {
                                return null;
                            }
                            if (text.startsWith("SELECT id FROM raw_mails where address = ?")) {
                                return null;
                            }
                            throw new Error(`Unhandled query: ${text}`);
                        },
                        async run() {
                            if (text.startsWith("INSERT or REPLACE INTO settings")) {
                                settings.set(String(args[0]), String(args[1]));
                                return { success: true };
                            }
                            if (text.startsWith("INSERT INTO raw_mails")) {
                                return { success: true };
                            }
                            throw new Error(`Unhandled statement: ${text}`);
                        },
                    };
                },
            };
        },
    };
    return { db: db as unknown as D1Database, settings };
}

function baseEnv(db: D1Database, extra: Record<string, unknown> = {}): Bindings {
    return {
        DB: db,
        JWT_SECRET,
        ADMIN_PASSWORDS: [ADMIN_AUTH_HEADER],
        DOMAINS: ["example.com", "notexample.com", "vipclients.com", "clients.com", "other.org", "e.com"],
        ...extra,
    } as Bindings;
}

async function saveAdminForwardRules(
    env: Bindings,
    emailForwardingList: { domains: string[]; forward: string }[],
): Promise<void> {
    const response = await worker.fetch(new Request("http://worker.test/admin/account_settings", {
        method: "POST",
        headers: {
            "content-type": "application/json",
            "x-admin-auth": ADMIN_AUTH_HEADER,
        },
        body: JSON.stringify({
            blockList: [],
            sendBlockList: [],
            verifiedAddressList: [],
            noLimitSendAddressList: [],
            emailRuleSettings: {
                blockReceiveUnknowAddressEmail: false,
                emailForwardingList,
            },
        }),
    }), env);
    const body = await response.text();
    assert.equal(response.status, 200, body);
}

function inboundMessage(recipient: string, raw = "Subject: hello\r\n\r\nreset code 000000") {
    const calls: ForwardCall[] = [];
    const message = {
        from: "sender@outside.test",
        to: recipient,
        raw,
        rawSize: raw.length,
        headers: new Headers({ "Message-ID": `<${recipient}>` }),
        setReject(_reason: string) { },
        async forward(rcptTo: string) {
            calls.push({ recipient: message.to, rcptTo, raw: message.raw });
        },
        async reply() { },
    };
    return { message: message as unknown as ForwardableEmailMessage, calls };
}

async function deliver(env: Bindings, recipient: string, raw?: string): Promise<ForwardCall[]> {
    const { message, calls } = inboundMessage(recipient, raw);
    await worker.email(message, env, {} as ExecutionContext);
    return calls;
}

function assertForwardedOnly(calls: ForwardCall[], recipient: string, rcptTo: string, raw: string) {
    assert.deepEqual(
        calls.map((call) => ({ recipient: call.recipient, rcptTo: call.rcptTo })),
        [{ recipient, rcptTo }],
        `expected one forward of ${recipient} to ${rcptTo}, got ${JSON.stringify(calls)}`,
    );
    assert.equal(calls[0].raw, raw);
}

function assertNotForwarded(calls: ForwardCall[], recipient: string) {
    assert.deepEqual(
        calls,
        [],
        `mail for ${recipient} was forwarded: ${JSON.stringify(calls)}`,
    );
}

test("admin rule for example.com forwards that domain and its subdomains", async () => {
    const { db } = createDb();
    const env = baseEnv(db);
    await saveAdminForwardRules(env, [{ domains: ["example.com"], forward: OUTSIDE_EXAMPLE }]);
    const raw = "Subject: welcome\r\n\r\nhello example";

    assertForwardedOnly(await deliver(env, "alice@example.com", raw), "alice@example.com", OUTSIDE_EXAMPLE, raw);
    assertForwardedOnly(await deliver(env, "alice@vip.example.com", raw), "alice@vip.example.com", OUTSIDE_EXAMPLE, raw);
    assertForwardedOnly(await deliver(env, "alice@a.b.example.com", raw), "alice@a.b.example.com", OUTSIDE_EXAMPLE, raw);
});

test("admin rule for example.com does not forward another domain that only ends with that text", async () => {
    const { db, settings } = createDb();
    const env = baseEnv(db);
    await saveAdminForwardRules(env, [{ domains: ["example.com"], forward: OUTSIDE_EXAMPLE }]);
    const stored = JSON.parse(settings.get("email_rule_settings") || "{}");
    assert.deepEqual(stored.emailForwardingList, [{ domains: ["example.com"], forward: OUTSIDE_EXAMPLE }]);

    for (const recipient of [
        "alice@notexample.com",
        "alice@sub.notexample.com",
        "alice@myexample.com",
        "alice@vipclients.com",
        "alice@example.com.evil.test",
        "example.com@elsewhere.test",
        "notexample.com@elsewhere.test",
    ]) {
        assertNotForwarded(await deliver(env, recipient), recipient);
    }
});

test("admin rule for clients.com does not forward vipclients.com", async () => {
    const { db } = createDb();
    const env = baseEnv(db);
    await saveAdminForwardRules(env, [{ domains: ["clients.com"], forward: OUTSIDE_CLIENTS }]);
    const raw = "Subject: account\r\n\r\nvip body";

    assertNotForwarded(await deliver(env, "alice@vipclients.com", raw), "alice@vipclients.com");
    assertNotForwarded(await deliver(env, "alice@sub.vipclients.com", raw), "alice@sub.vipclients.com");
    assertForwardedOnly(await deliver(env, "alice@clients.com", raw), "alice@clients.com", OUTSIDE_CLIENTS, raw);
    assertForwardedOnly(await deliver(env, "alice@a.clients.com", raw), "alice@a.clients.com", OUTSIDE_CLIENTS, raw);
});

test("admin rule for a short domain does not forward a longer domain that contains it", async () => {
    const { db } = createDb();
    const env = baseEnv(db);
    await saveAdminForwardRules(env, [{ domains: ["e.com"], forward: OUTSIDE_SHORT }]);
    const raw = "Subject: code\r\n\r\n123456";

    assertNotForwarded(await deliver(env, "alice@example.com", raw), "alice@example.com");
    assertNotForwarded(await deliver(env, "alice@notexample.com", raw), "alice@notexample.com");
    assertForwardedOnly(await deliver(env, "alice@e.com", raw), "alice@e.com", OUTSIDE_SHORT, raw);
    assertForwardedOnly(await deliver(env, "alice@a.e.com", raw), "alice@a.e.com", OUTSIDE_SHORT, raw);
});

test("one admin rule that lists both a domain and a longer colliding name forwards the longer name once", async () => {
    const { db } = createDb();
    const env = baseEnv(db);
    await saveAdminForwardRules(env, [{
        domains: ["example.com", "notexample.com"],
        forward: OUTSIDE_EXAMPLE,
    }]);
    const raw = "Subject: once\r\n\r\nonce";

    assertForwardedOnly(await deliver(env, "alice@notexample.com", raw), "alice@notexample.com", OUTSIDE_EXAMPLE, raw);
    assertForwardedOnly(await deliver(env, "alice@example.com", raw), "alice@example.com", OUTSIDE_EXAMPLE, raw);
});

test("admin rules forward only the mailbox selected for the recipient domain", async () => {
    const { db } = createDb();
    const env = baseEnv(db);
    await saveAdminForwardRules(env, [
        { domains: ["example.com"], forward: OUTSIDE_EXAMPLE },
        { domains: ["other.org"], forward: OUTSIDE_OTHER },
    ]);
    const raw = "Subject: which\r\n\r\nwhich mailbox";

    assertForwardedOnly(await deliver(env, "alice@other.org", raw), "alice@other.org", OUTSIDE_OTHER, raw);
    assertForwardedOnly(await deliver(env, "alice@vip.example.com", raw), "alice@vip.example.com", OUTSIDE_EXAMPLE, raw);
    assertNotForwarded(await deliver(env, "alice@notexample.com", raw), "alice@notexample.com");
    assertNotForwarded(await deliver(env, "alice@notother.org", raw), "alice@notother.org");
});

test("SUBDOMAIN_FORWARD_ADDRESS_LIST json forwards only the configured domain", async () => {
    const { db } = createDb();
    const env = baseEnv(db, {
        SUBDOMAIN_FORWARD_ADDRESS_LIST: JSON.stringify([
            { domains: ["example.com"], forward: OUTSIDE_EXAMPLE },
            { domains: ["other.org"], forward: OUTSIDE_OTHER },
        ]),
    });
    const raw = "Subject: env\r\n\r\nenv body";

    assertForwardedOnly(await deliver(env, "alice@example.com", raw), "alice@example.com", OUTSIDE_EXAMPLE, raw);
    assertForwardedOnly(await deliver(env, "alice@vip.example.com", raw), "alice@vip.example.com", OUTSIDE_EXAMPLE, raw);
    assertForwardedOnly(await deliver(env, "bob@other.org", raw), "bob@other.org", OUTSIDE_OTHER, raw);
    assertNotForwarded(await deliver(env, "alice@notexample.com", raw), "alice@notexample.com");
    assertNotForwarded(await deliver(env, "alice@sub.notexample.com", raw), "alice@sub.notexample.com");
    assertNotForwarded(await deliver(env, "alice@myexample.com", raw), "alice@myexample.com");
    assertNotForwarded(await deliver(env, "alice@vipclients.com", raw), "alice@vipclients.com");
    assertNotForwarded(await deliver(env, "example.com@elsewhere.test", raw), "example.com@elsewhere.test");
    assertNotForwarded(await deliver(env, "alice@notother.org", raw), "alice@notother.org");
});

test("SUBDOMAIN_FORWARD_ADDRESS_LIST object form uses the same domain boundary", async () => {
    const { db } = createDb();
    const env = baseEnv(db, {
        SUBDOMAIN_FORWARD_ADDRESS_LIST: [
            { domains: ["clients.com"], forward: OUTSIDE_CLIENTS },
        ],
    });
    const raw = "Subject: object\r\n\r\nobject body";

    assertNotForwarded(await deliver(env, "alice@vipclients.com", raw), "alice@vipclients.com");
    assertForwardedOnly(await deliver(env, "alice@clients.com", raw), "alice@clients.com", OUTSIDE_CLIENTS, raw);
    assertForwardedOnly(await deliver(env, "alice@a.clients.com", raw), "alice@a.clients.com", OUTSIDE_CLIENTS, raw);
});

test("env and admin rules do not lend each other their forward mailboxes", async () => {
    const { db } = createDb();
    const env = baseEnv(db, {
        SUBDOMAIN_FORWARD_ADDRESS_LIST: JSON.stringify([
            { domains: ["example.com"], forward: OUTSIDE_EXAMPLE },
        ]),
    });
    await saveAdminForwardRules(env, [
        { domains: ["other.org"], forward: OUTSIDE_OTHER },
    ]);
    const raw = "Subject: both\r\n\r\nboth sources";

    assertForwardedOnly(await deliver(env, "alice@example.com", raw), "alice@example.com", OUTSIDE_EXAMPLE, raw);
    assertForwardedOnly(await deliver(env, "alice@shop.other.org", raw), "alice@shop.other.org", OUTSIDE_OTHER, raw);
    assertNotForwarded(await deliver(env, "alice@notexample.com", raw), "alice@notexample.com");
    assertNotForwarded(await deliver(env, "alice@vipclients.com", raw), "alice@vipclients.com");
    assertNotForwarded(await deliver(env, "other.org@notexample.com", raw), "other.org@notexample.com");
});

test("a rule with an empty domain list still forwards every message", async () => {
    const { db } = createDb();
    const env = baseEnv(db);
    await saveAdminForwardRules(env, [{ domains: [], forward: OUTSIDE_CATCH_ALL }]);
    const raw = "Subject: all\r\n\r\ncatch all";

    assertForwardedOnly(await deliver(env, "alice@notexample.com", raw), "alice@notexample.com", OUTSIDE_CATCH_ALL, raw);
    assertForwardedOnly(await deliver(env, "alice@example.com", raw), "alice@example.com", OUTSIDE_CATCH_ALL, raw);
});

test("no forward rule copies nothing", async () => {
    const { db } = createDb();
    const env = baseEnv(db);
    assertNotForwarded(await deliver(env, "alice@notexample.com"), "alice@notexample.com");
    assertNotForwarded(await deliver(env, "alice@example.com"), "alice@example.com");
});
