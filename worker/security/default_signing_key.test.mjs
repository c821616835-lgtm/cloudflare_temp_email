/**
 * Signing-key contract for the worker.
 *
 * These tests fail while a deployment copied from wrangler.toml.template can
 * authenticate forged tokens. They pass once both of the following hold:
 *
 * 1. wrangler.toml.template does not assign JWT_SECRET a non-empty value.
 * 2. Before issuing or accepting any token, the worker rejects a signing key
 *    that is empty, shorter than 32 characters, or equal to a non-empty value
 *    still assigned in that template. A different key of at least 32
 *    characters still authenticates, and a token signed with another key does
 *    not.
 *
 * The worker under test is the bundled worker/src/worker.ts entrypoint running
 * in workerd. Tokens are HS256 tokens produced by hono's Jwt.sign, the same
 * library and algorithm the worker uses to verify them.
 *
 * Not covered here: Telegram mailbox-token checks in
 * worker/src/telegram_api/common.ts and worker/src/telegram_api/miniapp.ts.
 * Those call Jwt.verify with JWT_SECRET as well, but every telegram route
 * requires TELEGRAM_BOT_TOKEN, which the template does not set. Passkey
 * registration and authentication also verify a JWT challenge, then still
 * require a WebAuthn assertion, so a forged challenge alone does not sign in.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createRequire } from "node:module";
import { mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, test } from "node:test";
import { fileURLToPath } from "node:url";

const workerDir = join(dirname(fileURLToPath(import.meta.url)), "..");
process.chdir(workerDir);
const templatePath = join(workerDir, "wrangler.toml.template");
const requireFromWrangler = createRequire(realpathSync(join(workerDir, "node_modules/wrangler/package.json")));
const { Miniflare } = requireFromWrangler("miniflare");
const { Jwt } = await import(join(workerDir, "node_modules/hono/dist/utils/jwt/index.js"));

const MINIMUM_KEY_LENGTH = 32;
const VICTIM_ADDRESS = "victim@example.test";
const OTHER_ADDRESS = "other@example.test";
const VICTIM_MAIL = "VICTIM-MAIL-MARKER";
const OTHER_MAIL = "OTHER-MAIL-MARKER";
const USER_EMAIL = "victim-user@example.test";
const ADMIN_ROLE = "admin";
const SHORT_KEY = "placeholder";
const LONG_KEY = "b".repeat(MINIMUM_KEY_LENGTH);
const OTHER_LONG_KEY = "c".repeat(MINIMUM_KEY_LENGTH);

const SCHEMA = [
    "CREATE TABLE IF NOT EXISTS raw_mails (id INTEGER PRIMARY KEY, message_id TEXT, source TEXT, address TEXT, raw TEXT, created_at DATETIME DEFAULT CURRENT_TIMESTAMP)",
    "CREATE TABLE IF NOT EXISTS address (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE, password TEXT, created_at DATETIME DEFAULT CURRENT_TIMESTAMP, updated_at DATETIME DEFAULT CURRENT_TIMESTAMP)",
    "CREATE TABLE IF NOT EXISTS address_sender (id INTEGER PRIMARY KEY, address TEXT UNIQUE, balance INTEGER DEFAULT 0, enabled INTEGER DEFAULT 1, created_at DATETIME DEFAULT CURRENT_TIMESTAMP)",
    "CREATE TABLE IF NOT EXISTS sendbox (id INTEGER PRIMARY KEY, address TEXT, raw TEXT, created_at DATETIME DEFAULT CURRENT_TIMESTAMP)",
    "CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, user_email TEXT UNIQUE NOT NULL, password TEXT NOT NULL, user_info TEXT, created_at DATETIME DEFAULT CURRENT_TIMESTAMP, updated_at DATETIME DEFAULT CURRENT_TIMESTAMP)",
    "CREATE TABLE IF NOT EXISTS users_address (id INTEGER PRIMARY KEY, user_id INTEGER, address_id INTEGER UNIQUE, created_at DATETIME DEFAULT CURRENT_TIMESTAMP)",
    "CREATE TABLE IF NOT EXISTS user_roles (id INTEGER PRIMARY KEY, user_id INTEGER UNIQUE NOT NULL, role_text TEXT, created_at DATETIME DEFAULT CURRENT_TIMESTAMP, updated_at DATETIME DEFAULT CURRENT_TIMESTAMP)",
    "CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT, created_at DATETIME DEFAULT CURRENT_TIMESTAMP, updated_at DATETIME DEFAULT CURRENT_TIMESTAMP)",
];

function assignedSigningKeys(templateText) {
    const values = [];
    for (const line of templateText.split(/\r?\n/)) {
        const trimmed = line.trim();
        if (trimmed.startsWith("#")) continue;
        const match = trimmed.match(/^JWT_SECRET\s*=\s*(.*?)\s*$/);
        if (!match) continue;
        let raw = match[1];
        if (raw.startsWith('"')) {
            const end = raw.indexOf('"', 1);
            raw = end === -1 ? raw.slice(1) : raw.slice(1, end);
        } else if (raw.startsWith("'")) {
            const end = raw.indexOf("'", 1);
            raw = end === -1 ? raw.slice(1) : raw.slice(1, end);
        } else {
            raw = raw.replace(/\s+#.*$/, "").trim();
        }
        if (raw.length > 0) values.push(raw);
    }
    return values;
}

let bundleReady;
function bundledWorker() {
    bundleReady ??= buildWorker();
    return bundleReady;
}

function buildWorker() {
    const dir = mkdtempSync(join(workerDir, "node_modules/.signing-key-bundle-"));
    const configPath = join(dir, "wrangler.toml");
    const entry = join(workerDir, "src/worker.ts");
    writeFileSync(configPath, `
name = "cloudflare_temp_email"
main = "${entry}"
compatibility_date = "2025-04-01"
compatibility_flags = [ "nodejs_compat" ]

[[d1_databases]]
binding = "DB"
database_name = "test"
database_id = "00000000-0000-0000-0000-000000000001"
`);
    const outdir = join(dir, "dist");
    const result = spawnSync(
        join(workerDir, "node_modules/.bin/wrangler"),
        ["deploy", "--dry-run", "--outdir", outdir, "--minify", "--config", configPath],
        {
            cwd: workerDir,
            env: { ...process.env, WRANGLER_SEND_METRICS: "false" },
            encoding: "utf8",
        },
    );
    if (result.status !== 0) {
        throw new Error(`worker bundle failed with status ${result.status}`);
    }
    const scriptPath = join(outdir, "worker.js");
    const source = readFileSync(scriptPath, "utf8").replace("//# sourceMappingURL=worker.js.map", "");
    writeFileSync(scriptPath, source);
    rmSync(join(outdir, "worker.js.map"), { force: true });
    return scriptPath;
}

let nextPort = 19100;

async function startWorker(signingKey) {
    const scriptPath = await bundledWorker();
    const mf = new Miniflare({
        modules: true,
        scriptPath,
        compatibilityDate: "2025-04-01",
        compatibilityFlags: ["nodejs_compat"],
        d1Databases: { DB: `db-${nextPort}` },
        d1Persist: false,
        port: nextPort++,
        bindings: {
            JWT_SECRET: signingKey,
            PREFIX: "tmp",
            ENABLE_USER_CREATE_EMAIL: true,
            ENABLE_USER_DELETE_EMAIL: true,
            ADMIN_USER_ROLE: ADMIN_ROLE,
            DOMAINS: ["example.test"],
            DEFAULT_DOMAINS: ["example.test"],
            BLACK_LIST: "",
        },
    });
    const db = await mf.getD1Database("DB");
    for (const sql of SCHEMA) {
        await db.prepare(sql).run();
    }
    await db.prepare("INSERT INTO address (id, name) VALUES (?, ?)").bind(1, VICTIM_ADDRESS).run();
    await db.prepare("INSERT INTO address (id, name) VALUES (?, ?)").bind(2, OTHER_ADDRESS).run();
    await db.prepare("INSERT INTO raw_mails (id, address, raw) VALUES (?, ?, ?)").bind(1, VICTIM_ADDRESS, VICTIM_MAIL).run();
    await db.prepare("INSERT INTO raw_mails (id, address, raw) VALUES (?, ?, ?)").bind(2, OTHER_ADDRESS, OTHER_MAIL).run();
    await db.prepare("INSERT INTO address_sender (address, balance, enabled) VALUES (?, ?, ?)").bind(VICTIM_ADDRESS, 5, 1).run();
    await db.prepare("INSERT INTO users (id, user_email, password) VALUES (?, ?, ?)").bind(7, USER_EMAIL, "not-used").run();
    await db.prepare("INSERT INTO users_address (id, user_id, address_id) VALUES (?, ?, ?)").bind(1, 7, 1).run();
    return { mf, db };
}

async function tokensFor(signingKey) {
    const now = Math.floor(Date.now() / 1000);
    const mailbox = await Jwt.sign(
        { address: VICTIM_ADDRESS, address_id: 1 },
        signingKey,
        "HS256",
    );
    const user = await Jwt.sign(
        { user_email: USER_EMAIL, user_id: 7, exp: now + 3600, iat: now },
        signingKey,
        "HS256",
    );
    const role = await Jwt.sign(
        { user_role: ADMIN_ROLE, exp: now + 3600, iat: now },
        signingKey,
        "HS256",
    );
    return { mailbox, user, role };
}

async function call(mf, path, init) {
    const response = await mf.dispatchFetch("http://example.test" + path, init);
    return { status: response.status, body: await response.text() };
}

function leaked(body) {
    return body.includes(VICTIM_MAIL)
        || body.includes(OTHER_MAIL)
        || body.includes(USER_EMAIL)
        || body.includes("Failed to send mail")
        || /"jwt"\s*:/.test(body)
        || body === "OK";
}

function assertRefused(label, status, body) {
    assert.equal(leaked(body), false, `${label} reached mailbox data or issued a token`);
    assert.ok(
        status === 400 || status === 401,
        `${label} was not refused (status ${status})`,
    );
}

async function countOf(db, sql, ...params) {
    const row = await db.prepare(sql).bind(...params).first("count");
    return Number(row);
}

async function expectRejected(signingKey) {
    const { mf, db } = await startWorker(signingKey);
    try {
        const { mailbox, user, role } = await tokensFor(signingKey);
        const bearer = { Authorization: `Bearer ${mailbox}` };
        const userHeader = { "x-user-token": user };
        const roleHeader = { "x-user-access-token": role };
        const json = { "content-type": "application/json" };

        const list = await call(mf, "/api/mails?limit=10&offset=0", { headers: bearer });
        assertRefused("GET /api/mails", list.status, list.body);

        const health = await call(mf, "/health_check");
        assertRefused("health check", health.status, health.body);

        const one = await call(mf, "/api/mail/1", { headers: bearer });
        assertRefused("GET /api/mail/1", one.status, one.body);

        const settings = await call(mf, "/user_api/settings", { headers: userHeader });
        assertRefused("GET /user_api/settings", settings.status, settings.body);

        const userMails = await call(mf, "/user_api/mails?limit=10&offset=0", { headers: userHeader });
        assertRefused("GET /user_api/mails", userMails.status, userMails.body);

        const adminAddresses = await call(mf, "/admin/address?limit=10&offset=0", { headers: roleHeader });
        assertRefused("GET /admin/address", adminAddresses.status, adminAddresses.body);

        const adminMails = await call(mf, "/admin/mails?limit=10&offset=0", { headers: roleHeader });
        assertRefused("GET /admin/mails", adminMails.status, adminMails.body);

        const sendBody = JSON.stringify({
            to_mail: OTHER_ADDRESS,
            subject: "subject",
            content: "content",
        });
        const send = await call(mf, "/api/send_mail", {
            method: "POST",
            headers: { ...bearer, ...json },
            body: sendBody,
        });
        assertRefused("POST /api/send_mail", send.status, send.body);

        const external = await call(mf, "/external/api/send_mail", {
            method: "POST",
            headers: json,
            body: JSON.stringify({
                token: mailbox,
                to_mail: OTHER_ADDRESS,
                subject: "subject",
                content: "content",
            }),
        });
        assertRefused("POST /external/api/send_mail", external.status, external.body);
        assert.equal(await countOf(db, "SELECT count(*) as count FROM sendbox"), 0, "sendbox gained a message");

        const senderBefore = await countOf(
            db,
            "SELECT count(*) as count FROM address_sender WHERE address = ?",
            OTHER_ADDRESS,
        );
        const requestAccess = await call(mf, "/api/requset_send_mail_access", {
            method: "POST",
            headers: bearer,
        });
        assertRefused("POST /api/requset_send_mail_access", requestAccess.status, requestAccess.body);
        assert.equal(
            await countOf(db, "SELECT count(*) as count FROM address_sender WHERE address = ?", OTHER_ADDRESS),
            senderBefore,
            "send access was created before the request was refused",
        );

        const mailsBefore = await countOf(db, "SELECT count(*) as count FROM raw_mails");
        const deleted = await call(mf, "/api/mails/1", { method: "DELETE", headers: bearer });
        assertRefused("DELETE /api/mails/1", deleted.status, deleted.body);
        assert.equal(
            await countOf(db, "SELECT count(*) as count FROM raw_mails"),
            mailsBefore,
            "a mailbox message was deleted before the request was refused",
        );

        const addressesBefore = await countOf(db, "SELECT count(*) as count FROM address");
        const adminDelete = await call(mf, "/admin/delete_address/2", { method: "DELETE", headers: roleHeader });
        assertRefused("DELETE /admin/delete_address/2", adminDelete.status, adminDelete.body);
        assert.equal(
            await countOf(db, "SELECT count(*) as count FROM address"),
            addressesBefore,
            "an address was deleted before the admin request was refused",
        );

        const createdName = "notcreated";
        const create = await call(mf, "/api/new_address", {
            method: "POST",
            headers: json,
            body: JSON.stringify({ name: createdName, domain: "example.test" }),
        });
        assertRefused("POST /api/new_address", create.status, create.body);
        assert.equal(
            await countOf(db, "SELECT count(*) as count FROM address WHERE name LIKE ?", `%${createdName}%`),
            0,
            "new_address created a mailbox before the request was refused",
        );
    } finally {
        await mf.dispose();
    }
}

describe("default JWT signing key", { concurrency: false, timeout: 180000 }, () => {
    test("wrangler.toml.template does not assign a signing key", () => {
        const assigned = assignedSigningKeys(readFileSync(templatePath, "utf8"));
        assert.equal(
            assigned.length,
            0,
            "wrangler.toml.template assigns JWT_SECRET a non-empty value",
        );
    });

    test("worker rejects the signing key assigned in wrangler.toml.template", async () => {
        const assigned = assignedSigningKeys(readFileSync(templatePath, "utf8"));
        if (assigned.length === 0) return;
        for (const signingKey of assigned) {
            await expectRejected(signingKey);
        }
    });

    test("worker rejects signing keys shorter than 32 characters", async () => {
        await expectRejected(SHORT_KEY);
        await expectRejected("a".repeat(MINIMUM_KEY_LENGTH - 1));
        await expectRejected("");
    });

    test("worker still authenticates a 32 character key and rejects a different one", async () => {
        const { mf, db } = await startWorker(LONG_KEY);
        try {
            const { mailbox, user, role } = await tokensFor(LONG_KEY);
            const bearer = { Authorization: `Bearer ${mailbox}` };
            const userHeader = { "x-user-token": user };
            const roleHeader = { "x-user-access-token": role };

            const health = await call(mf, "/health_check");
            assert.equal(health.status, 200);
            assert.equal(health.body, "OK");

            const list = await call(mf, "/api/mails?limit=10&offset=0", { headers: bearer });
            assert.equal(list.status, 200);
            assert.equal(list.body.includes(VICTIM_MAIL), true);
            assert.equal(list.body.includes(OTHER_MAIL), false);

            const one = await call(mf, "/api/mail/1", { headers: bearer });
            assert.equal(one.status, 200);
            assert.equal(one.body.includes(VICTIM_MAIL), true);
            assert.equal(one.body.includes(OTHER_MAIL), false);

            const settings = await call(mf, "/user_api/settings", { headers: userHeader });
            assert.equal(settings.status, 200);
            assert.equal(settings.body.includes(USER_EMAIL), true);

            const userMails = await call(mf, "/user_api/mails?limit=10&offset=0", { headers: userHeader });
            assert.equal(userMails.status, 200);
            assert.equal(userMails.body.includes(VICTIM_MAIL), true);
            assert.equal(userMails.body.includes(OTHER_MAIL), false);

            const adminAddresses = await call(mf, "/admin/address?limit=10&offset=0", { headers: roleHeader });
            assert.equal(adminAddresses.status, 200);
            assert.equal(adminAddresses.body.includes(VICTIM_ADDRESS), true);
            assert.equal(adminAddresses.body.includes(OTHER_ADDRESS), true);

            const adminMails = await call(mf, "/admin/mails?limit=10&offset=0", { headers: roleHeader });
            assert.equal(adminMails.status, 200);
            assert.equal(adminMails.body.includes(VICTIM_MAIL), true);
            assert.equal(adminMails.body.includes(OTHER_MAIL), true);

            const send = await call(mf, "/api/send_mail", {
                method: "POST",
                headers: { ...bearer, "content-type": "application/json" },
                body: JSON.stringify({
                    to_mail: OTHER_ADDRESS,
                    subject: "subject",
                    content: "content",
                }),
            });
            assert.equal(send.status, 400);
            assert.equal(send.body.includes("Failed to send mail"), true);
            assert.equal(await countOf(db, "SELECT count(*) as count FROM sendbox"), 0);

            const external = await call(mf, "/external/api/send_mail", {
                method: "POST",
                headers: { "content-type": "application/json" },
                body: JSON.stringify({
                    token: mailbox,
                    to_mail: OTHER_ADDRESS,
                    subject: "subject",
                    content: "content",
                }),
            });
            assert.equal(external.status, 400);
            assert.equal(external.body.includes("Failed to send mail"), true);

            const forged = await tokensFor(OTHER_LONG_KEY);
            const wrongMailbox = await call(mf, "/api/mails?limit=10&offset=0", {
                headers: { Authorization: `Bearer ${forged.mailbox}` },
            });
            assert.equal(wrongMailbox.status, 401);
            assert.equal(wrongMailbox.body.includes(VICTIM_MAIL), false);

            const wrongUser = await call(mf, "/user_api/settings", {
                headers: { "x-user-token": forged.user },
            });
            assert.equal(wrongUser.status, 401);
            assert.equal(wrongUser.body.includes(USER_EMAIL), false);

            const wrongRole = await call(mf, "/admin/mails?limit=10&offset=0", {
                headers: { "x-user-access-token": forged.role },
            });
            assert.equal(wrongRole.status, 401);
            assert.equal(wrongRole.body.includes(VICTIM_MAIL), false);

            const created = await call(mf, "/api/new_address", {
                method: "POST",
                headers: { "content-type": "application/json" },
                body: JSON.stringify({ name: "created", domain: "example.test" }),
            });
            assert.equal(created.status, 200);
            const createdBody = JSON.parse(created.body);
            assert.equal(typeof createdBody.jwt, "string");
            assert.equal(createdBody.jwt.length > 0, true);
            assert.equal(
                await countOf(db, "SELECT count(*) as count FROM address WHERE name = ?", "tmpcreated@example.test"),
                1,
            );
        } finally {
            await mf.dispose();
        }
    });
});
