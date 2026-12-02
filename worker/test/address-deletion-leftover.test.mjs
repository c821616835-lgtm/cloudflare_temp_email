/**
 * Admin address deletion must remove mailbox rows stored under that
 * address name before the name can be registered again.
 *
 * Run from the worker directory, after installing dependencies:
 *   pnpm install
 *   node --test test/address-deletion-leftover.test.mjs
 *
 * These assertions fail while deletion of the address row is committed
 * while inbox, sent, send-access, or auto-reply rows for that name remain.
 */
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, realpathSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { after, before, describe, test } from "node:test";

const workerDir = new URL("..", import.meta.url);
const schemaSql = readFileSync(new URL("../../db/schema.sql", import.meta.url), "utf8");
const esbuildBin = realpathSync(new URL("../node_modules/wrangler/node_modules/.bin/esbuild", import.meta.url));

const DOMAIN = "example.com";
const LOCAL_PART = "holder1";
const OTHER_LOCAL_PART = "otherbox";
const PREFIX = "tmp";
const INBOX_MARKER = "previous-inbox-body-marker";
const SENT_MARKER = "previous-sent-body-marker";
const AUTO_MARKER = "previous-auto-reply-marker";
const OTHER_MARKER = "unrelated-inbox-body-marker";
const SENDER_BALANCE = 17;
const PLACEHOLDER_ADMIN_AUTH = "placeholder-admin-auth";
const PLACEHOLDER_JWT_SECRET = "placeholder-jwt-secret";

let workerMod;

function meta(changes, lastRowId) {
    return {
        duration: 0,
        size_after: 0,
        rows_read: 0,
        rows_written: changes,
        last_row_id: Number(lastRowId || 0),
        changed_db: changes !== 0,
        changes,
        served_by: "node:sqlite",
        served_by_primary: true,
    };
}

/**
 * D1 binding backed by node:sqlite.
 *
 * Statement shape follows workerd v1.20251011.0
 * src/cloudflare/internal/d1-api.ts (prepare/bind/run/all/first/batch):
 * each run/all/first is one autocommitted statement, and batch is one
 * transaction. success is true whenever SQLite does not throw, including
 * a delete that changes zero rows, matching miniflare 4.20251011.1
 * dist/src/workers/d1/database.worker.js #query.
 *
 * After every committed delete of address rows, names that are no longer
 * stored are checked for leftover mailbox rows. A batch is checked only
 * after it commits, because miniflare runs the whole batch inside
 * storage.transactionSync.
 */
class SqliteD1 {
    constructor() {
        this.db = new DatabaseSync(":memory:");
        this.db.exec(schemaSql);
        this.exposures = [];
        this.inBatch = false;
        this.pendingNames = [];
    }

    prepare(query) {
        return new SqliteD1Statement(this, query, []);
    }

    async batch(statements) {
        if (!statements.length) {
            throw new Error("No SQL statements detected.");
        }
        this.inBatch = true;
        this.pendingNames = [];
        this.db.exec("BEGIN IMMEDIATE");
        try {
            const results = [];
            for (const statement of statements) {
                results.push(statement._run("run"));
            }
            this.db.exec("COMMIT");
            this.inBatch = false;
            this.#checkNames(this.pendingNames);
            this.pendingNames = [];
            return results;
        } catch (error) {
            this.inBatch = false;
            this.pendingNames = [];
            try {
                this.db.exec("ROLLBACK");
            } catch {
                // The transaction may already be closed.
            }
            throw error;
        }
    }

    async exec(query) {
        this.db.exec(query);
        return { count: 0, duration: 0 };
    }

    _execute(sql, params, mode, colName) {
        const trimmed = sql.trim();
        const addressDelete = trimmed.match(/^delete\s+from\s+address\b([\s\S]*)$/i);
        let deletedNames = [];
        if (addressDelete) {
            deletedNames = this.db.prepare(`SELECT name FROM address ${addressDelete[1]}`).all(...params)
                .map((row) => row.name);
        }
        const statement = this.db.prepare(sql);
        if (mode === "run") {
            const info = statement.run(...params);
            const changes = Number(info.changes || 0);
            if (deletedNames.length) {
                this.#noteDeletedNames(deletedNames);
            }
            return {
                success: true,
                meta: meta(changes, info.lastInsertRowid),
                results: [],
            };
        }
        const rows = mode === "first"
            ? (() => {
                const row = statement.get(...params);
                return row ? [row] : [];
            })()
            : statement.all(...params);
        if (mode === "first") {
            if (!rows.length) {
                return null;
            }
            if (colName !== undefined) {
                if (rows[0][colName] === undefined) {
                    throw new Error(`D1_COLUMN_NOTFOUND: Column not found (${colName})`);
                }
                return rows[0][colName];
            }
            return rows[0];
        }
        return {
            success: true,
            meta: meta(0, 0),
            results: rows,
        };
    }

    #noteDeletedNames(names) {
        if (this.inBatch) {
            this.pendingNames.push(...names);
            return;
        }
        this.#checkNames(names);
    }

    #checkNames(names) {
        for (const name of names) {
            const stillThere = this.db.prepare(
                "SELECT id FROM address WHERE name = ?"
            ).get(name);
            if (stillThere) {
                continue;
            }
            const rawMails = this.db.prepare(
                "SELECT COUNT(*) AS count FROM raw_mails WHERE address = ?"
            ).get(name).count;
            const sentItems = this.db.prepare(
                "SELECT COUNT(*) AS count FROM sendbox WHERE address = ?"
            ).get(name).count;
            const sendAccess = this.db.prepare(
                "SELECT COUNT(*) AS count FROM address_sender WHERE address = ?"
            ).get(name).count;
            const autoReplies = this.db.prepare(
                "SELECT COUNT(*) AS count FROM auto_reply_mails WHERE address = ?"
            ).get(name).count;
            if (rawMails || sentItems || sendAccess || autoReplies) {
                this.exposures.push({
                    name,
                    rawMails,
                    sentItems,
                    sendAccess,
                    autoReplies,
                });
            }
        }
    }
}

class SqliteD1Statement {
    constructor(database, sql, params) {
        this.database = database;
        this.sql = sql;
        this.params = params;
    }

    bind(...values) {
        return new SqliteD1Statement(this.database, this.sql, values);
    }

    _run(mode, colName) {
        return this.database._execute(this.sql, this.params, mode, colName);
    }

    async run() {
        return this._run("run");
    }

    async all() {
        return this._run("all");
    }

    async first(colName) {
        return this._run("first", colName);
    }
}

function documentedEnv(db) {
    return {
        DB: db,
        JWT_SECRET: PLACEHOLDER_JWT_SECRET,
        PREFIX,
        DOMAINS: [DOMAIN],
        DEFAULT_DOMAINS: [DOMAIN],
        DEFAULT_LANG: "en",
        ENABLE_USER_CREATE_EMAIL: true,
        ENABLE_USER_DELETE_EMAIL: true,
        ENABLE_AUTO_REPLY: true,
        ADMIN_PASSWORDS: [PLACEHOLDER_ADMIN_AUTH],
        CREATE_ADDRESS_DEFAULT_DOMAIN_FIRST: true,
    };
}

function executionContext() {
    return {
        waitUntil() {},
        passThroughOnException() {},
    };
}

async function callWorker(db, method, path, { json, token, admin = false } = {}) {
    const headers = new Headers();
    if (json !== undefined) {
        headers.set("content-type", "application/json");
    }
    if (token) {
        headers.set("authorization", `Bearer ${token}`);
    }
    if (admin) {
        headers.set("x-admin-auth", PLACEHOLDER_ADMIN_AUTH);
    }
    const response = await workerMod.default.fetch(new Request(`https://worker.test${path}`, {
        method,
        headers,
        body: json === undefined ? undefined : JSON.stringify(json),
    }), documentedEnv(db), executionContext());
    const text = await response.text();
    let body = text;
    try {
        body = JSON.parse(text);
    } catch {
        // Leave non-JSON responses as text.
    }
    return { status: response.status, body, text };
}

async function createAddress(db, localPart) {
    const created = await callWorker(db, "POST", "/api/new_address", {
        json: { name: localPart, domain: DOMAIN },
    });
    assert.equal(created.status, 200, `create address failed: ${created.text}`);
    assert.equal(created.body.address, `${PREFIX}${localPart}@${DOMAIN}`);
    return created.body;
}

async function deliverInbox(db, address, marker) {
    const raw = [
        `From: notifier@${DOMAIN}`,
        `To: ${address}`,
        "Subject: verification",
        "Message-ID: <marker@example.com>",
        "",
        marker,
    ].join("\r\n");
    const rejected = [];
    await workerMod.default.email({
        from: `notifier@${DOMAIN}`,
        to: address,
        raw,
        rawSize: raw.length,
        headers: new Headers({ "Message-ID": "<marker@example.com>" }),
        setReject(reason) {
            rejected.push(reason);
        },
        async forward() {},
        async reply() {},
    }, documentedEnv(db), executionContext());
    assert.deepEqual(rejected, [], `inbound mail was rejected: ${rejected.join(",")}`);
    const stored = db.db.prepare(
        "SELECT raw FROM raw_mails WHERE address = ?"
    ).all(address);
    assert.equal(stored.some((row) => String(row.raw).includes(marker)), true, "inbound mail was not stored");
}

async function addressId(db, address) {
    const listed = await callWorker(
        db,
        "GET",
        `/admin/address?query=${encodeURIComponent(address)}&limit=10&offset=0`,
        { admin: true },
    );
    assert.equal(listed.status, 200, `admin address list failed: ${listed.text}`);
    const row = listed.body.results.find((item) => item.name === address);
    assert.ok(row, `admin address list did not include ${address}`);
    return row.id;
}

describe("address deletion leftover mailbox", () => {
    before(() => {
        const dir = mkdtempSync(join(tmpdir(), "address-deletion-"));
        const outfile = join(dir, "worker.cjs");
        execFileSync(esbuildBin, [
            "src/worker.ts",
            "--bundle",
            "--format=cjs",
            "--platform=node",
            "--target=node22",
            `--outfile=${outfile}`,
            "--alias:cloudflare:sockets=./test/stubs/cloudflare-sockets.cjs",
            "--external:cloudflare:email",
        ], { cwd: new URL(".", workerDir), stdio: "inherit" });
        const loaded = createRequire(import.meta.url)(outfile);
        workerMod = loaded.default ? loaded : { default: loaded };
    });

    after(() => {
        workerMod = undefined;
    });

    test("the mailbox holder can delete their own address without leaving mail behind", async () => {
        const db = new SqliteD1();
        const created = await createAddress(db, "selfdelete");
        await deliverInbox(db, created.address, "self-delete-inbox-marker");
        const removed = await callWorker(db, "DELETE", "/api/delete_address", {
            token: created.jwt,
        });
        assert.equal(removed.status, 200, removed.text);
        assert.deepEqual(db.exposures, []);
        const recreated = await createAddress(db, "selfdelete");
        const mails = await callWorker(db, "GET", "/api/mails?limit=20&offset=0", {
            token: recreated.jwt,
        });
        assert.equal(mails.status, 200, mails.text);
        assert.equal(
            mails.body.results.some((row) => String(row.raw).includes("self-delete-inbox-marker")),
            false,
        );
    });

    test("admin deletion must not leave the previous mailbox for the next registrant of that name", async () => {
        const db = new SqliteD1();
        const created = await createAddress(db, LOCAL_PART);
        const unrelated = await createAddress(db, OTHER_LOCAL_PART);
        await deliverInbox(db, created.address, INBOX_MARKER);
        await deliverInbox(db, unrelated.address, OTHER_MARKER);

        const requested = await callWorker(db, "POST", "/api/requset_send_mail_access", {
            token: created.jwt,
        });
        assert.equal(requested.status, 200, requested.text);
        const senders = await callWorker(
            db,
            "GET",
            `/admin/address_sender?address=${encodeURIComponent(created.address)}&limit=10&offset=0`,
            { admin: true },
        );
        assert.equal(senders.status, 200, senders.text);
        assert.equal(senders.body.results.length, 1);
        const updatedSender = await callWorker(db, "POST", "/admin/address_sender", {
            admin: true,
            json: {
                address: created.address,
                address_id: senders.body.results[0].id,
                balance: SENDER_BALANCE,
                enabled: true,
            },
        });
        assert.equal(updatedSender.status, 200, updatedSender.text);

        // Same insert the send-mail handler uses after a message is accepted.
        // Sending itself needs an external transport, which this test does not call.
        const savedSent = await db.prepare(
            "INSERT INTO sendbox (address, raw) VALUES (?, ?)"
        ).bind(created.address, JSON.stringify({
            version: "v2",
            content: SENT_MARKER,
        })).run();
        assert.equal(savedSent.success, true);

        const savedReply = await callWorker(db, "POST", "/api/auto_reply", {
            token: created.jwt,
            json: {
                auto_reply: {
                    name: "Previous",
                    source_prefix: "noreply@",
                    subject: "auto",
                    message: AUTO_MARKER,
                    enabled: true,
                },
            },
        });
        assert.equal(savedReply.status, 200, savedReply.text);

        const id = await addressId(db, created.address);
        const unauthenticated = await callWorker(db, "DELETE", `/admin/delete_address/${id}`);
        assert.equal(unauthenticated.status, 401);

        const removed = await callWorker(db, "DELETE", `/admin/delete_address/${id}`, {
            admin: true,
        });
        const addressRow = db.db.prepare(
            "SELECT id FROM address WHERE name = ?"
        ).get(created.address);

        const failures = [];
        const expect = (condition, message) => {
            if (!condition) {
                failures.push(message);
            }
        };
        expect(removed.status === 200, `admin delete status ${removed.status}: ${removed.text}`);
        expect(!addressRow, "admin delete left the address row in place");
        expect(
            db.exposures.length === 0,
            `address name was free while previous mailbox rows remained: ${JSON.stringify(db.exposures)}`,
        );

        const recreated = await callWorker(db, "POST", "/api/new_address", {
            json: { name: LOCAL_PART, domain: DOMAIN },
        });
        expect(recreated.status === 200, `second create failed: ${recreated.text}`);
        if (recreated.status === 200) {
            expect(recreated.body.address === created.address, "recreated address name differed");
            const inbox = await callWorker(db, "GET", "/api/mails?limit=20&offset=0", {
                token: recreated.body.jwt,
            });
            const sent = await callWorker(db, "GET", "/api/sendbox?limit=20&offset=0", {
                token: recreated.body.jwt,
            });
            const settings = await callWorker(db, "GET", "/api/settings", {
                token: recreated.body.jwt,
            });
            const autoReply = await callWorker(db, "GET", "/api/auto_reply", {
                token: recreated.body.jwt,
            });
            const previousInbox = inbox.status === 200
                ? inbox.body.results.filter((row) => String(row.raw).includes(INBOX_MARKER))
                : [];
            const previousSent = sent.status === 200
                ? sent.body.results.filter((row) => String(row.raw).includes(SENT_MARKER))
                : [];
            expect(inbox.status === 200, `inbox list failed: ${inbox.text}`);
            expect(previousInbox.length === 0, `new holder read previous inbox: ${JSON.stringify(previousInbox)}`);
            if (previousInbox.length === 1) {
                const one = await callWorker(
                    db,
                    "GET",
                    `/api/mail/${previousInbox[0].id}`,
                    { token: recreated.body.jwt },
                );
                expect(
                    !(one.status === 200 && one.body && String(one.body.raw).includes(INBOX_MARKER)),
                    "new holder read the previous message by id",
                );
            }
            expect(sent.status === 200, `sent list failed: ${sent.text}`);
            expect(previousSent.length === 0, `new holder read previous sent items: ${JSON.stringify(previousSent)}`);
            expect(settings.status === 200, `settings failed: ${settings.text}`);
            expect(
                !(settings.status === 200 && settings.body.send_balance === SENDER_BALANCE),
                `new holder received previous send balance ${settings.body && settings.body.send_balance}`,
            );
            expect(autoReply.status === 200, `auto reply read failed: ${autoReply.text}`);
            expect(
                !(autoReply.status === 200 && autoReply.body && autoReply.body.message === AUTO_MARKER),
                `new holder read previous auto reply: ${autoReply.text}`,
            );
        }

        const unrelatedInbox = await callWorker(db, "GET", "/api/mails?limit=20&offset=0", {
            token: unrelated.jwt,
        });
        expect(unrelatedInbox.status === 200, `unrelated inbox list failed: ${unrelatedInbox.text}`);
        expect(
            unrelatedInbox.status === 200
                && unrelatedInbox.body.results.some((row) => String(row.raw).includes(OTHER_MARKER)),
            "deletion removed mail for a different address",
        );

        assert.deepEqual(failures, []);
    });
});
