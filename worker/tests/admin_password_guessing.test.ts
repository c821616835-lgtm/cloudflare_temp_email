/**
 * Spec for the admin-password guessing flaw.
 *
 * These tests call the worker fetch handler. They fail while a caller can
 * keep submitting x-admin-auth guesses, and while a matching admin password
 * by itself lists mailboxes, mints a mailbox login token, reads stored mail,
 * returns OAuth client secrets, changes a user's role, or resets a user's
 * password.
 *
 * A fix should make this file pass. Expected behavior:
 *
 * 1. Per-IP failure budget. After 5 requests from the same cf-connecting-ip
 *    whose x-admin-auth value is not accepted, that IP is locked out. The
 *    next admin request from that IP, including one whose x-admin-auth
 *    matches a configured password, responds 429 and does not run the
 *    admin handler. A different cf-connecting-ip is not locked by those
 *    failures. The in-memory RATE_LIMITER in this file returns
 *    { success: false } after 5 limit() calls for the same key. The
 *    in-memory KV binding stores put() values, including expirationTtl.
 * 2. Password policy. A configured admin password shorter than 8 characters
 *    is never accepted, whether ADMIN_PASSWORDS is an array or a JSON
 *    string. Every password listed on the ADMIN_PASSWORDS line in
 *    worker/wrangler.toml.template is never accepted. A longer password
 *    that is not one of those sample values is still accepted for ordinary
 *    admin reads such as the address list.
 * 3. Second factor on takeover routes. A matching admin password alone is
 *    not enough for routes that mint a mailbox login token, return or
 *    replace OAuth client secrets, change user roles, or reset a user
 *    password. Those routes also accept the existing admin role token:
 *    header x-user-access-token, HS256, signed with JWT_SECRET, unexpired
 *    exp, and user_role equal to ADMIN_USER_ROLE. A refusal must happen
 *    before any write (no new address, no replaced secret, no role change,
 *    no password change).
 *
 * The lockout is the shared /admin middleware. Failures are spread across
 * several admin routes so a limit on only one route does not pass. Routes
 * that use that middleware but do not have their own case here: cleanup,
 * auto cleanup, webhook settings, mail webhook, worker configs, send mail,
 * db version/initialize/migration, ip blacklist, account settings, address
 * delete/clear, address sender, sendbox, user settings, bind address, and
 * role address config.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { Jwt } from "hono/utils/jwt";

import worker from "../src/worker";

declare const __TEST_REPO_ROOT__: string;

const FAILURE_BUDGET = 5;
const MIN_ADMIN_PASSWORD_LENGTH = 8;
const JWT_SECRET = "placeholder-jwt-secret";
const ACCEPTED_ADMIN_PASSWORD = "placeholder-admin-password";
const SHORT_ADMIN_PASSWORD = "sevench";
const MAILBOX = "victim-mailbox@example.test";
const STORED_MESSAGE = "stored-message-body-placeholder";
const OAUTH_SECRET = "placeholder-oauth-client-secret";
const OAUTH_SECRET_REPLACEMENT = "placeholder-oauth-client-secret-replaced";
const USER_PASSWORD = "placeholder-user-password";
const RESET_PASSWORD = "placeholder-reset-password";
const ADMIN_ROLE = "admin";
const MEMBER_ROLE = "member";

type Harness = {
    env: Record<string, unknown>;
    db: DatabaseSync;
};

function loadSchema(): string {
    return readFileSync(join(__TEST_REPO_ROOT__, "db/schema.sql"), "utf8");
}

function sampleAdminPasswords(): string[] {
    const template = readFileSync(
        join(__TEST_REPO_ROOT__, "worker/wrangler.toml.template"),
        "utf8",
    );
    const line = template.split(/\r?\n/).find((entry) =>
        /^\s*#?\s*ADMIN_PASSWORDS\s*=/.test(entry)
    );
    if (!line) {
        throw new Error("ADMIN_PASSWORDS line missing from wrangler.toml.template");
    }
    const encoded = line.slice(line.indexOf("["), line.lastIndexOf("]") + 1);
    const parsed = JSON.parse(encoded) as unknown;
    if (!Array.isArray(parsed) || parsed.length < 1 || parsed.some((item) => typeof item !== "string")) {
        throw new Error("ADMIN_PASSWORDS sample in wrangler.toml.template is not a string list");
    }
    return parsed as string[];
}

function createKv() {
    const store = new Map<string, { value: string; expiresAt: number | null }>();
    return {
        async get(key: string, type?: string): Promise<unknown> {
            const item = store.get(key);
            if (!item) return null;
            if (item.expiresAt !== null && Date.now() > item.expiresAt) {
                store.delete(key);
                return null;
            }
            if (type === "json") return JSON.parse(item.value);
            return item.value;
        },
        async put(key: string, value: string, opts?: { expirationTtl?: number }): Promise<void> {
            const ttl = opts?.expirationTtl;
            store.set(key, {
                value: String(value),
                expiresAt: typeof ttl === "number" ? Date.now() + ttl * 1000 : null,
            });
        },
        async delete(key: string): Promise<void> {
            store.delete(key);
        },
    };
}

function createRateLimiter() {
    const counts = new Map<string, number>();
    return {
        async limit(options: { key: string }): Promise<{ success: boolean }> {
            const next = (counts.get(options.key) || 0) + 1;
            counts.set(options.key, next);
            return { success: next <= FAILURE_BUDGET };
        },
    };
}

function createDb(): DatabaseSync {
    const db = new DatabaseSync(":memory:");
    db.exec(loadSchema());
    return db;
}

function wrapDb(db: DatabaseSync) {
    return {
        prepare(sql: string) {
            const statement = db.prepare(sql);
            const bound = (...params: unknown[]) => ({
                async first(column?: string): Promise<unknown> {
                    const row = statement.get(...params) as Record<string, unknown> | undefined;
                    if (!row) return null;
                    if (column) return row[column];
                    return row;
                },
                async all(): Promise<{ results: unknown[] }> {
                    return { results: statement.all(...params) };
                },
                async run(): Promise<{ success: boolean; meta: { changes: number } }> {
                    const result = statement.run(...params);
                    return { success: true, meta: { changes: Number(result.changes) } };
                },
            });
            return {
                bind: (...params: unknown[]) => bound(...params),
                first: (column?: string) => bound().first(column),
                all: () => bound().all(),
                run: () => bound().run(),
            };
        },
    };
}

function createHarness(adminPasswords: string | string[]): Harness {
    const db = createDb();
    db.prepare(
        `INSERT INTO address (id, name) VALUES (?, ?)`,
    ).run(1, MAILBOX);
    db.prepare(
        `INSERT INTO raw_mails (id, message_id, source, address, raw) VALUES (?, ?, ?, ?, ?)`,
    ).run(1, "message-placeholder", "sender@example.test", MAILBOX, STORED_MESSAGE);
    db.prepare(
        `INSERT INTO users (id, user_email, password) VALUES (?, ?, ?)`,
    ).run(1, "user@example.test", USER_PASSWORD);
    db.prepare(
        `INSERT INTO user_roles (id, user_id, role_text) VALUES (?, ?, ?)`,
    ).run(1, 1, MEMBER_ROLE);
    db.prepare(
        `INSERT INTO settings (key, value) VALUES (?, ?)`,
    ).run("oauth2_settings", JSON.stringify([oauthRecord(OAUTH_SECRET)]));

    const env = {
        DB: wrapDb(db),
        KV: createKv(),
        RATE_LIMITER: createRateLimiter(),
        JWT_SECRET,
        ADMIN_PASSWORDS: adminPasswords,
        ADMIN_USER_ROLE: ADMIN_ROLE,
        DOMAINS: ["example.test"],
        DEFAULT_DOMAINS: ["example.test"],
        USER_ROLES: [
            { domains: ["example.test"], role: ADMIN_ROLE, prefix: "" },
            { domains: ["example.test"], role: MEMBER_ROLE, prefix: "tmp" },
        ],
    };
    return { env, db };
}

function oauthRecord(clientSecret: string) {
    return {
        name: "example-oauth",
        clientID: "placeholder-oauth-client-id",
        clientSecret,
        authorizationURL: "https://example.test/authorize",
        accessTokenURL: "https://example.test/token",
        accessTokenFormat: "json",
        userInfoURL: "https://example.test/userinfo",
        redirectURL: "https://example.test/callback",
        userEmailKey: "email",
        scope: "openid email",
    };
}

async function signAdminRoleToken(): Promise<string> {
    return await Jwt.sign({
        user_role: ADMIN_ROLE,
        exp: Math.floor(Date.now() / 1000) + 3600,
    }, JWT_SECRET, "HS256");
}

async function call(
    env: Record<string, unknown>,
    path: string,
    init: {
        method?: string;
        ip?: string;
        adminPassword?: string;
        roleToken?: string;
        bearer?: string;
        body?: unknown;
    } = {},
): Promise<{ status: number; text: string }> {
    const headers = new Headers();
    if (init.ip) headers.set("cf-connecting-ip", init.ip);
    if (init.adminPassword !== undefined) headers.set("x-admin-auth", init.adminPassword);
    if (init.roleToken) headers.set("x-user-access-token", init.roleToken);
    if (init.bearer) headers.set("authorization", `Bearer ${init.bearer}`);
    let body: string | undefined;
    if (init.body !== undefined) {
        headers.set("content-type", "application/json");
        body = JSON.stringify(init.body);
    }
    const response = await worker.fetch(new Request(`https://worker.test${path}`, {
        method: init.method || "GET",
        headers,
        body,
    }), env);
    return { status: response.status, text: await response.text() };
}

function settingValue(db: DatabaseSync, key: string): string | null {
    const row = db.prepare(
        `SELECT value FROM settings WHERE key = ?`,
    ).get(key) as { value: string } | undefined;
    return row ? row.value : null;
}

function roleText(db: DatabaseSync, userId: number): string | null {
    const row = db.prepare(
        `SELECT role_text FROM user_roles WHERE user_id = ?`,
    ).get(userId) as { role_text: string } | undefined;
    return row ? row.role_text : null;
}

function userPassword(db: DatabaseSync, userId: number): string | null {
    const row = db.prepare(
        `SELECT password FROM users WHERE id = ?`,
    ).get(userId) as { password: string } | undefined;
    return row ? row.password : null;
}

function addressExists(db: DatabaseSync, name: string): boolean {
    const row = db.prepare(
        `SELECT id FROM address WHERE name = ?`,
    ).get(name) as { id: number } | undefined;
    return Boolean(row);
}

test("repeated admin password guesses lock that IP out before a correct guess", async () => {
    const { env, db } = createHarness([ACCEPTED_ADMIN_PASSWORD]);
    const ip = "203.0.113.10";
    const wrongGuesses: Array<[string, string]> = [
        ["/admin/address?limit=10&offset=0", "GET"],
        ["/admin/statistics", "GET"],
        ["/admin/users?limit=10&offset=0", "GET"],
        ["/admin/mails?limit=10&offset=0", "GET"],
        ["/admin/user_oauth2_settings", "GET"],
    ];
    assert.equal(wrongGuesses.length, FAILURE_BUDGET);

    for (let i = 0; i < wrongGuesses.length; i++) {
        const [path, method] = wrongGuesses[i];
        const failed = await call(env, path, {
            method,
            ip,
            adminPassword: `placeholder-wrong-admin-auth-${i}`,
        });
        assert.notEqual(failed.status, 200);
        assert.equal(failed.text.includes(MAILBOX), false);
        assert.equal(failed.text.includes(STORED_MESSAGE), false);
        assert.equal(failed.text.includes(OAUTH_SECRET), false);
    }

    const lockedAddressList = await call(env, "/admin/address?limit=10&offset=0", {
        ip,
        adminPassword: ACCEPTED_ADMIN_PASSWORD,
    });
    assert.equal(lockedAddressList.text.includes(MAILBOX), false);
    assert.equal(lockedAddressList.status, 429);

    const lockedMails = await call(env, "/admin/mails?limit=10&offset=0", {
        ip,
        adminPassword: ACCEPTED_ADMIN_PASSWORD,
    });
    assert.equal(lockedMails.status, 429);
    assert.equal(lockedMails.text.includes(STORED_MESSAGE), false);

    const lockedToken = await call(env, "/admin/show_password/1", {
        ip,
        adminPassword: ACCEPTED_ADMIN_PASSWORD,
    });
    assert.equal(lockedToken.status, 429);
    assert.equal(lockedToken.text.includes("jwt"), false);

    const lockedOauth = await call(env, "/admin/user_oauth2_settings", {
        ip,
        adminPassword: ACCEPTED_ADMIN_PASSWORD,
    });
    assert.equal(lockedOauth.status, 429);
    assert.equal(lockedOauth.text.includes(OAUTH_SECRET), false);

    const lockedRole = await call(env, "/admin/user_roles", {
        method: "POST",
        ip,
        adminPassword: ACCEPTED_ADMIN_PASSWORD,
        body: { user_id: 1, role_text: ADMIN_ROLE },
    });
    assert.equal(lockedRole.status, 429);
    assert.equal(roleText(db, 1), MEMBER_ROLE);

    const lockedReset = await call(env, "/admin/users/1/reset_password", {
        method: "POST",
        ip,
        adminPassword: ACCEPTED_ADMIN_PASSWORD,
        body: { password: RESET_PASSWORD },
    });
    assert.equal(lockedReset.status, 429);
    assert.equal(userPassword(db, 1), USER_PASSWORD);

    const otherIp = await call(env, "/admin/address?limit=10&offset=0", {
        ip: "203.0.113.11",
        adminPassword: ACCEPTED_ADMIN_PASSWORD,
    });
    assert.equal(otherIp.status, 200);
    assert.equal(otherIp.text.includes(MAILBOX), true);
});

test("a configured admin password shorter than 8 characters is rejected", async () => {
    assert.ok(SHORT_ADMIN_PASSWORD.length < MIN_ADMIN_PASSWORD_LENGTH);
    assert.ok(!sampleAdminPasswords().includes(SHORT_ADMIN_PASSWORD));

    for (const configured of [[SHORT_ADMIN_PASSWORD], JSON.stringify([SHORT_ADMIN_PASSWORD])]) {
        const { env } = createHarness(configured);
        const response = await call(env, "/admin/address?limit=10&offset=0", {
            ip: "203.0.113.20",
            adminPassword: SHORT_ADMIN_PASSWORD,
        });
        assert.equal(response.status, 401);
        assert.equal(response.text.includes(MAILBOX), false);
    }
});

test("admin passwords copied from the sample config are rejected", async () => {
    const samples = sampleAdminPasswords();
    for (const configured of [samples, JSON.stringify(samples)]) {
        const { env } = createHarness(configured);
        for (const sample of samples) {
            const response = await call(env, "/admin/statistics", {
                ip: "203.0.113.30",
                adminPassword: sample,
            });
            assert.equal(response.status, 401, "sample admin password from wrangler.toml.template was accepted");
            assert.equal(response.text.includes(MAILBOX), false);
        }
    }
});

test("a longer admin password still opens ordinary admin reads", async () => {
    assert.ok(ACCEPTED_ADMIN_PASSWORD.length >= MIN_ADMIN_PASSWORD_LENGTH);
    assert.ok(!sampleAdminPasswords().includes(ACCEPTED_ADMIN_PASSWORD));
    for (const configured of [[ACCEPTED_ADMIN_PASSWORD], JSON.stringify([ACCEPTED_ADMIN_PASSWORD])]) {
        const { env } = createHarness(configured);
        const response = await call(env, "/admin/address?limit=10&offset=0", {
            ip: "203.0.113.40",
            adminPassword: ACCEPTED_ADMIN_PASSWORD,
        });
        assert.equal(response.status, 200);
        assert.equal(response.text.includes(MAILBOX), true);
    }
});

test("admin password alone cannot mint a mailbox token or read stored mail", async () => {
    const { env, db } = createHarness([ACCEPTED_ADMIN_PASSWORD]);
    const ip = "203.0.113.50";
    const minted = await call(env, "/admin/show_password/1", {
        ip,
        adminPassword: ACCEPTED_ADMIN_PASSWORD,
    });
    let mailed = "";
    if (minted.status === 200) {
        const parsed = JSON.parse(minted.text) as { jwt?: string };
        const mail = await call(env, "/api/mails?limit=10&offset=0", {
            ip,
            bearer: parsed.jwt,
        });
        mailed = mail.text;
    }
    assert.equal(mailed.includes(STORED_MESSAGE), false);
    assert.equal(minted.status, 401);
    assert.equal(minted.text.includes("jwt"), false);

    const created = await call(env, "/admin/new_address", {
        method: "POST",
        ip,
        adminPassword: ACCEPTED_ADMIN_PASSWORD,
        body: { name: "takenover", domain: "example.test", enablePrefix: false },
    });
    assert.equal(created.status, 401);
    assert.equal(created.text.includes("jwt"), false);
    assert.equal(addressExists(db, "takenover@example.test"), false);

    const roleToken = await signAdminRoleToken();
    const allowed = await call(env, "/admin/show_password/1", {
        ip: "203.0.113.51",
        roleToken,
    });
    assert.equal(allowed.status, 200);
    const parsed = JSON.parse(allowed.text) as { jwt?: string };
    assert.equal(typeof parsed.jwt, "string");

    const mail = await call(env, "/api/mails?limit=10&offset=0", {
        ip: "203.0.113.51",
        bearer: parsed.jwt,
    });
    assert.equal(mail.status, 200);
    assert.equal(mail.text.includes(STORED_MESSAGE), true);
});

test("admin password alone cannot read or replace OAuth client secrets", async () => {
    const { env, db } = createHarness([ACCEPTED_ADMIN_PASSWORD]);
    const ip = "203.0.113.60";
    const listed = await call(env, "/admin/user_oauth2_settings", {
        ip,
        adminPassword: ACCEPTED_ADMIN_PASSWORD,
    });
    assert.equal(listed.text.includes(OAUTH_SECRET), false);
    assert.equal(listed.status, 401);

    const replaced = await call(env, "/admin/user_oauth2_settings", {
        method: "POST",
        ip,
        adminPassword: ACCEPTED_ADMIN_PASSWORD,
        body: [oauthRecord(OAUTH_SECRET_REPLACEMENT)],
    });
    const stored = settingValue(db, "oauth2_settings") || "";
    assert.equal(stored.includes(OAUTH_SECRET_REPLACEMENT), false);
    assert.equal(stored.includes(OAUTH_SECRET), true);
    assert.equal(replaced.status, 401);

    const roleToken = await signAdminRoleToken();
    const allowed = await call(env, "/admin/user_oauth2_settings", {
        ip: "203.0.113.61",
        roleToken,
    });
    assert.equal(allowed.status, 200);
    assert.equal(allowed.text.includes(OAUTH_SECRET), true);
});

test("admin password alone cannot change a user role or reset a user password", async () => {
    const { env, db } = createHarness([ACCEPTED_ADMIN_PASSWORD]);
    const ip = "203.0.113.70";
    const role = await call(env, "/admin/user_roles", {
        method: "POST",
        ip,
        adminPassword: ACCEPTED_ADMIN_PASSWORD,
        body: { user_id: 1, role_text: ADMIN_ROLE },
    });
    assert.equal(roleText(db, 1), MEMBER_ROLE);
    assert.equal(role.status, 401);

    const reset = await call(env, "/admin/users/1/reset_password", {
        method: "POST",
        ip,
        adminPassword: ACCEPTED_ADMIN_PASSWORD,
        body: { password: RESET_PASSWORD },
    });
    assert.equal(userPassword(db, 1), USER_PASSWORD);
    assert.equal(reset.status, 401);

    const roleToken = await signAdminRoleToken();
    const allowed = await call(env, "/admin/user_roles", {
        method: "POST",
        ip: "203.0.113.71",
        roleToken,
        body: { user_id: 1, role_text: ADMIN_ROLE },
    });
    assert.equal(allowed.status, 200);
    assert.equal(roleText(db, 1), ADMIN_ROLE);
});
