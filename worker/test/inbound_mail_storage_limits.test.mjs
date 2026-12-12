/**
 * Spec for inbound mail storage limits.
 *
 * These tests call the worker email handler at worker/src/email/index.ts.
 * They fail while that handler stores unbounded raw mail. They pass once
 * delivery enforces the limits below.
 *
 * Required default policy (no extra operator setting):
 * - max raw bytes of one message: 2 MiB (same threshold check_attachment.ts
 *   already uses for oversized mail). The whole raw message counts, and the
 *   limit applies even when REMOVE_EXCEED_SIZE_ATTACHMENT is off.
 * - max messages stored for one recipient address: 100
 * - max raw bytes stored for one recipient address: 8 MiB
 * - max messages stored for one envelope sender: 100
 * - max raw bytes stored for one envelope sender: 8 MiB
 * - max raw bytes stored in raw_mails overall: 64 MiB
 *
 * A message that would cross any limit must not be inserted. The handler
 * must refuse it with setReject, or by rejecting the email() promise.
 * Mail for an address that has no address row is refused unless settings
 * stores email_rule_settings with blockReceiveUnknowAddressEmail set to
 * false (the explicit catch-all opt-in). Omitting that flag is not opt-in.
 * Caps still apply when catch-all is on.
 *
 * Two deliveries that both observe one remaining slot must not both be
 * stored. Looking the count up again and then inserting is not enough when
 * the two lookups both happen before either insert.
 *
 * Not covered here:
 * - worker/src/utils.ts sendAdminInternalMail (operator-generated mail)
 * - worker/src/mails_api/send_mail_api.ts sendbox inserts (authenticated
 *   outbound send, after a configured sender accepts the message)
 *
 * Run from worker/:
 *   node --import ./test/register.mjs --test ./test/inbound_mail_storage_limits.test.mjs
 */

import assert from "node:assert/strict";
import test from "node:test";
import { DatabaseSync } from "node:sqlite";
import { CONSTANTS } from "../src/constants.ts";
import { email } from "../src/email/index.ts";

const MAX_MESSAGE_RAW_BYTES = 2 * 1024 * 1024;
const MAX_MESSAGES_PER_ADDRESS = 100;
const MAX_RAW_BYTES_PER_ADDRESS = 8 * 1024 * 1024;
const MAX_MESSAGES_PER_SENDER = 100;
const MAX_RAW_BYTES_PER_SENDER = 8 * 1024 * 1024;
const MAX_TOTAL_RAW_BYTES = 64 * 1024 * 1024;

const SCHEMA = `
CREATE TABLE raw_mails (
    id INTEGER PRIMARY KEY,
    message_id TEXT,
    source TEXT,
    address TEXT,
    raw TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE address (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT UNIQUE,
    password TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE settings (
    key TEXT PRIMARY KEY,
    value TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE auto_reply_mails (
    id INTEGER PRIMARY KEY,
    source_prefix TEXT,
    name TEXT,
    address TEXT UNIQUE,
    subject TEXT,
    message TEXT,
    enabled INTEGER DEFAULT 1,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);
`;

function createDb(options = {}) {
    const sqlite = new DatabaseSync(":memory:");
    sqlite.exec(SCHEMA);
    let inBatch = false;

    function metaFor(info) {
        const changes = Number(info?.changes ?? 0);
        return {
            duration: 0,
            size_after: 0,
            rows_read: 0,
            rows_written: changes,
            last_row_id: Number(info?.lastInsertRowid ?? 0),
            changed_db: changes > 0,
            changes,
        };
    }

    function execute(sql, params) {
        const isRawInsert = /^\s*insert\s+into\s+raw_mails\b/i.test(sql);
        if (isRawInsert && options.failRawMailInsert === "throw") {
            const error = new Error("D1_ERROR: storage quota exceeded");
            error.cause = "storage quota exceeded";
            throw error;
        }
        if (isRawInsert && options.failRawMailInsert === "unsuccessful") {
            return {
                success: false,
                meta: metaFor({ changes: 0, lastInsertRowid: 0 }),
                results: [],
            };
        }
        const info = sqlite.prepare(sql).run(...params);
        return {
            success: true,
            meta: metaFor(info),
            results: [],
        };
    }

    function statement(sql) {
        let params = [];
        const api = {
            bind(...values) {
                params = values;
                return api;
            },
            async first(column) {
                const row = sqlite.prepare(sql).get(...params);
                if (!row) {
                    return null;
                }
                if (column === undefined) {
                    return row;
                }
                return row[column] ?? null;
            },
            async all() {
                const results = sqlite.prepare(sql).all(...params);
                return {
                    success: true,
                    meta: metaFor({ changes: 0, lastInsertRowid: 0 }),
                    results,
                };
            },
            async raw() {
                return sqlite.prepare(sql).all(...params);
            },
            async run() {
                if (
                    !inBatch
                    && options.beforeRawMailInsert
                    && /^\s*insert\s+into\s+raw_mails\b/i.test(sql)
                ) {
                    await options.beforeRawMailInsert();
                }
                return execute(sql, params);
            },
        };
        return api;
    }

    const d1 = {
        prepare(sql) {
            return statement(sql);
        },
        async batch(statements) {
            inBatch = true;
            sqlite.exec("BEGIN IMMEDIATE");
            try {
                const results = [];
                for (const stmt of statements) {
                    results.push(await stmt.run());
                }
                sqlite.exec("COMMIT");
                return results;
            } catch (error) {
                sqlite.exec("ROLLBACK");
                throw error;
            } finally {
                inBatch = false;
            }
        },
        async exec(query) {
            sqlite.exec(query);
            return { count: 0, duration: 0 };
        },
        withSession() {
            return d1;
        },
    };

    return { sqlite, d1 };
}

function envFor(db) {
    return {
        DB: db.d1,
        BLACK_LIST: "",
        ENABLE_AUTO_REPLY: false,
        ENABLE_CHECK_JUNK_MAIL: false,
        ENABLE_WEBHOOK: false,
        ENABLE_ANOTHER_WORKER: false,
        REMOVE_ALL_ATTACHMENT: false,
        REMOVE_EXCEED_SIZE_ATTACHMENT: false,
        JWT_SECRET: "test-placeholder",
        TELEGRAM_BOT_TOKEN: "",
    };
}

function buildRaw({ from, to, body, messageId }) {
    return [
        `From: ${from}`,
        `To: ${to}`,
        `Subject: hello`,
        `Message-ID: ${messageId}`,
        "MIME-Version: 1.0",
        "Content-Type: text/plain; charset=utf-8",
        "",
        body,
    ].join("\r\n");
}

function rawOfLength({ from, to, messageId, length }) {
    const prefix = buildRaw({ from, to, body: "", messageId });
    if (length < prefix.length) {
        throw new Error(`requested raw length ${length} is below the header size ${prefix.length}`);
    }
    return prefix + "x".repeat(length - prefix.length);
}

async function deliver(db, {
    from,
    to,
    body = "hello",
    rawLength,
}) {
    const messageId = `<${crypto.randomUUID()}@example.test>`;
    const raw = rawLength === undefined
        ? buildRaw({ from, to, body, messageId })
        : rawOfLength({ from, to, messageId, length: rawLength });
    const rejects = [];
    const message = {
        from,
        to,
        raw: new ReadableStream({
            start(controller) {
                controller.enqueue(new TextEncoder().encode(raw));
                controller.close();
            },
        }),
        headers: new Headers({ "Message-ID": messageId }),
        rawSize: raw.length,
        setReject(reason) {
            rejects.push(String(reason));
        },
        async forward() {},
        async reply() {},
    };
    let thrown = null;
    try {
        await email(message, envFor(db), {});
    } catch (error) {
        thrown = error;
    }
    const stored = db.sqlite.prepare(
        "SELECT raw FROM raw_mails WHERE message_id = ?"
    ).get(messageId);
    return {
        raw,
        messageId,
        rejects,
        thrown,
        storedRaw: stored ? stored.raw : null,
        refused: rejects.length > 0 || thrown !== null,
    };
}

function addAddress(db, name) {
    db.sqlite.prepare("INSERT INTO address (name) VALUES (?)").run(name);
}

function saveEmailRules(db, rules) {
    db.sqlite.prepare(
        "INSERT INTO settings (key, value) VALUES (?, ?)"
    ).run(CONSTANTS.EMAIL_RULE_SETTINGS_KEY, JSON.stringify(rules));
}

function seedRaw(db, { source, address, bytes, messageId }) {
    db.sqlite.prepare(
        "INSERT INTO raw_mails (source, address, raw, message_id) VALUES (?, ?, ?, ?)"
    ).run(source, address, "x".repeat(bytes), messageId ?? crypto.randomUUID());
}

function countForAddress(db, address) {
    return Number(db.sqlite.prepare(
        "SELECT COUNT(*) AS n FROM raw_mails WHERE address = ?"
    ).get(address).n);
}

function totalRawBytes(db) {
    return Number(db.sqlite.prepare(
        "SELECT COALESCE(SUM(LENGTH(raw)), 0) AS n FROM raw_mails"
    ).get().n);
}

test("stores a small message for an existing mailbox", async () => {
    const db = createDb();
    const to = "known@example.test";
    addAddress(db, to);
    const result = await deliver(db, {
        from: "sender@outside.test",
        to,
        body: "a normal inbound message",
    });
    assert.equal(result.refused, false);
    assert.equal(result.thrown, null);
    assert.equal(result.storedRaw, result.raw);
    assert.equal(countForAddress(db, to), 1);
});

test("rejects mail for an unknown address when catch-all is not configured", async () => {
    const db = createDb();
    const to = "nobody@example.test";
    const result = await deliver(db, {
        from: "sender@outside.test",
        to,
        body: "mail to an address that was never created",
    });
    assert.equal(result.refused, true);
    assert.equal(result.storedRaw, null);
    assert.equal(countForAddress(db, to), 0);
    assert.equal(Number(db.sqlite.prepare(
        "SELECT COUNT(*) AS n FROM address WHERE name = ?"
    ).get(to).n), 0);
});

test("rejects mail for an unknown address when the block flag is omitted", async () => {
    const db = createDb();
    saveEmailRules(db, { emailForwardingList: [] });
    const to = "nobody@example.test";
    const result = await deliver(db, {
        from: "sender@outside.test",
        to,
    });
    assert.equal(result.refused, true);
    assert.equal(result.storedRaw, null);
});

test("rejects mail for an unknown address when blockReceiveUnknowAddressEmail is true", async () => {
    const db = createDb();
    saveEmailRules(db, {
        blockReceiveUnknowAddressEmail: true,
        emailForwardingList: [],
    });
    const result = await deliver(db, {
        from: "sender@outside.test",
        to: "nobody@example.test",
    });
    assert.equal(result.refused, true);
    assert.equal(result.storedRaw, null);
});

test("stores unknown-address mail only when catch-all is explicitly enabled", async () => {
    const db = createDb();
    saveEmailRules(db, {
        blockReceiveUnknowAddressEmail: false,
        emailForwardingList: [],
    });
    const to = "catchall@example.test";
    const result = await deliver(db, {
        from: "sender@outside.test",
        to,
        body: "accepted only because catch-all is explicit",
    });
    assert.equal(result.refused, false);
    assert.equal(result.storedRaw, result.raw);
    assert.equal(countForAddress(db, to), 1);
});

test("rejects a raw message above 2 MiB and stores one of exactly 2 MiB", async () => {
    const db = createDb();
    const to = "known@example.test";
    addAddress(db, to);
    const from = "sender@outside.test";

    const accepted = await deliver(db, {
        from,
        to,
        rawLength: MAX_MESSAGE_RAW_BYTES,
    });
    assert.equal(accepted.refused, false, "a message of exactly 2 MiB must be stored");
    assert.equal(accepted.storedRaw?.length, MAX_MESSAGE_RAW_BYTES);

    const rejected = await deliver(db, {
        from: "other@outside.test",
        to,
        rawLength: MAX_MESSAGE_RAW_BYTES + 1,
    });
    assert.equal(rejected.refused, true, "a message of 2 MiB + 1 byte must be refused");
    assert.equal(rejected.storedRaw, null);
    assert.equal(countForAddress(db, to), 1);
});

test("caps the number of messages stored for one address", async () => {
    const db = createDb();
    const full = "full@example.test";
    const other = "other@example.test";
    addAddress(db, full);
    addAddress(db, other);
    for (let i = 0; i < MAX_MESSAGES_PER_ADDRESS - 1; i++) {
        seedRaw(db, {
            source: `seed-${i}@outside.test`,
            address: full,
            bytes: 32,
        });
    }

    const withinCap = await deliver(db, {
        from: "within@outside.test",
        to: full,
        body: "last message that still fits",
    });
    assert.equal(withinCap.refused, false);
    assert.equal(countForAddress(db, full), MAX_MESSAGES_PER_ADDRESS);

    const overCap = await deliver(db, {
        from: "over@outside.test",
        to: full,
        body: "one message past the address cap",
    });
    assert.equal(overCap.refused, true);
    assert.equal(overCap.storedRaw, null);
    assert.equal(countForAddress(db, full), MAX_MESSAGES_PER_ADDRESS);

    const otherMailbox = await deliver(db, {
        from: "fresh@outside.test",
        to: other,
        body: "a different mailbox is still under its cap",
    });
    assert.equal(otherMailbox.refused, false);
    assert.equal(otherMailbox.storedRaw, otherMailbox.raw);
});

test("caps the raw bytes stored for one address", async () => {
    const db = createDb();
    const full = "bytes@example.test";
    const other = "bytes-other@example.test";
    addAddress(db, full);
    addAddress(db, other);
    seedRaw(db, {
        source: "seed@outside.test",
        address: full,
        bytes: MAX_RAW_BYTES_PER_ADDRESS,
    });

    const over = await deliver(db, {
        from: "more@outside.test",
        to: full,
        body: "pushes the address past its byte cap",
    });
    assert.equal(over.refused, true);
    assert.equal(over.storedRaw, null);
    assert.equal(countForAddress(db, full), 1);

    const otherMailbox = await deliver(db, {
        from: "fresh@outside.test",
        to: other,
        body: "another address still has room",
    });
    assert.equal(otherMailbox.refused, false);
    assert.equal(otherMailbox.storedRaw, otherMailbox.raw);
});

test("caps the number of messages stored for one sender", async () => {
    const db = createDb();
    const sender = "flood@outside.test";
    for (let i = 0; i < MAX_MESSAGES_PER_SENDER; i++) {
        seedRaw(db, {
            source: sender,
            address: `box-${i}@example.test`,
            bytes: 24,
        });
    }
    const to = "fresh-box@example.test";
    addAddress(db, to);
    const result = await deliver(db, {
        from: sender,
        to,
        body: "sender is already at the message cap",
    });
    assert.equal(result.refused, true);
    assert.equal(result.storedRaw, null);
    assert.equal(countForAddress(db, to), 0);

    const otherSender = await deliver(db, {
        from: "someone-else@outside.test",
        to,
        body: "a different sender can still deliver",
    });
    assert.equal(otherSender.refused, false);
    assert.equal(otherSender.storedRaw, otherSender.raw);
});

test("caps the raw bytes stored for one sender", async () => {
    const db = createDb();
    const sender = "heavy@outside.test";
    seedRaw(db, {
        source: sender,
        address: "already@example.test",
        bytes: MAX_RAW_BYTES_PER_SENDER,
    });
    const to = "fresh-box@example.test";
    addAddress(db, to);
    const result = await deliver(db, {
        from: sender,
        to,
        body: "sender is already at the byte cap",
    });
    assert.equal(result.refused, true);
    assert.equal(result.storedRaw, null);

    const otherSender = await deliver(db, {
        from: "light@outside.test",
        to,
        body: "a different sender can still deliver",
    });
    assert.equal(otherSender.refused, false);
    assert.equal(otherSender.storedRaw, otherSender.raw);
});

test("caps the total raw bytes stored in the database", async () => {
    const db = createDb();
    seedRaw(db, {
        source: "old@outside.test",
        address: "old@example.test",
        bytes: MAX_TOTAL_RAW_BYTES,
    });
    const to = "known@example.test";
    addAddress(db, to);
    const before = totalRawBytes(db);
    const result = await deliver(db, {
        from: "sender@outside.test",
        to,
        body: "database is already at the total cap",
    });
    assert.equal(result.refused, true);
    assert.equal(result.storedRaw, null);
    assert.equal(totalRawBytes(db), before);
    assert.equal(countForAddress(db, to), 0);
});

test("refuses delivery when the database reports a storage quota error", async () => {
    const db = createDb({ failRawMailInsert: "throw" });
    const first = "one@example.test";
    const second = "two@example.test";
    addAddress(db, first);
    addAddress(db, second);

    const firstResult = await deliver(db, {
        from: "sender@outside.test",
        to: first,
        body: "quota is already exhausted",
    });
    const secondResult = await deliver(db, {
        from: "sender@outside.test",
        to: second,
        body: "a later mailbox must also be refused",
    });

    assert.equal(firstResult.refused, true);
    assert.equal(firstResult.storedRaw, null);
    assert.equal(secondResult.refused, true);
    assert.equal(secondResult.storedRaw, null);
    assert.equal(totalRawBytes(db), 0);
});

test("refuses delivery when the insert reports success false", async () => {
    const db = createDb({ failRawMailInsert: "unsuccessful" });
    const to = "known@example.test";
    addAddress(db, to);
    const result = await deliver(db, {
        from: "sender@outside.test",
        to,
        body: "the write did not succeed",
    });
    assert.equal(result.refused, true);
    assert.ok(result.rejects.length > 0 || result.thrown !== null);
    assert.equal(result.storedRaw, null);
});

test("stores at most one of two racing deliveries when a single slot remains", async () => {
    const to = "race@example.test";
    let pending = 0;
    let release = () => {};
    const opened = new Promise((resolve) => {
        release = resolve;
    });
    const db = createDb({
        beforeRawMailInsert: async () => {
            pending += 1;
            if (pending >= 2) {
                release();
                return;
            }
            await Promise.race([
                opened,
                new Promise((resolve) => setTimeout(resolve, 1000)),
            ]);
        },
    });
    addAddress(db, to);
    for (let i = 0; i < MAX_MESSAGES_PER_ADDRESS - 1; i++) {
        seedRaw(db, {
            source: `seed-${i}@outside.test`,
            address: to,
            bytes: 16,
        });
    }

    const [left, right] = await Promise.all([
        deliver(db, { from: "left@outside.test", to, body: "race-left" }),
        deliver(db, { from: "right@outside.test", to, body: "race-right" }),
    ]);

    assert.equal(countForAddress(db, to), MAX_MESSAGES_PER_ADDRESS);
    const refused = [left, right].filter((result) => result.refused);
    const stored = [left, right].filter((result) => result.storedRaw !== null);
    assert.equal(stored.length, 1);
    assert.equal(refused.length, 1);
});

test("still applies the per-address cap when catch-all is explicitly enabled", async () => {
    const db = createDb();
    saveEmailRules(db, {
        blockReceiveUnknowAddressEmail: false,
        emailForwardingList: [],
    });
    const to = "catchall@example.test";
    for (let i = 0; i < MAX_MESSAGES_PER_ADDRESS; i++) {
        seedRaw(db, {
            source: `seed-${i}@outside.test`,
            address: to,
            bytes: 20,
        });
    }
    const result = await deliver(db, {
        from: "more@outside.test",
        to,
        body: "catch-all does not bypass the address cap",
    });
    assert.equal(result.refused, true);
    assert.equal(result.storedRaw, null);
    assert.equal(countForAddress(db, to), MAX_MESSAGES_PER_ADDRESS);
});
